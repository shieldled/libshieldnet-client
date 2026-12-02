/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * Failing poll calls and closed sockets. The program supplies the poll (WSAPoll)
 * that the library objects linked into it call, so a test can make it fail, and counts the
 * calls.
 */
#ifndef _WIN32
#define _GNU_SOURCE /* ppoll */
#endif
#include "snc_proto.h"
#include "snc_test.h"
#include "fake_device.h"
#include "test_net.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <time.h>
#endif

#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

/* ---- the poll the library calls --------------------------------------- */

/* Polls whose first socket is watch, and those of no socket at all, are the loop's. */
static atomic_intptr_t watch = PLAT_BAD_SOCK;
static atomic_int fail_err;   /* the error, 0: none */
static atomic_int fail_left;  /* how many more calls fail; negative: until cleared */
static atomic_int fail_empty; /* fail the polls of no socket too */
static atomic_int polls, failed;
/* Watched polls whose set holds this socket, or PLAT_BAD_SOCK. */
static atomic_intptr_t stale = PLAT_BAD_SOCK;
static atomic_int stale_polls;

static void see(plat_sock s)
{
    if (s == PLAT_BAD_SOCK || s == atomic_load(&stale)) atomic_fetch_add(&stale_polls, 1);
}

/* Count the call; the error it must fail with, or 0. */
static int hook(size_t n, plat_sock first)
{
    if (n ? first != atomic_load(&watch) : !atomic_load(&fail_empty)) return 0;
    atomic_fetch_add(&polls, 1);
    int e = atomic_load(&fail_err), left = atomic_load(&fail_left);
    if (!e || !left) return 0;
    if (left > 0) atomic_fetch_sub(&fail_left, 1);
    atomic_fetch_add(&failed, 1);
    return e;
}

#ifdef _WIN32
#define ERR_TRANSIENT WSAENOBUFS
#define ERR_INVALID   WSAEINVAL
#define ERR_FAULT     WSAEFAULT

static atomic_int report; /* the revents to report for the first socket, 0: the real ones */

int WSAAPI WSAPoll(LPWSAPOLLFD p, ULONG n, INT timeout)
{
    typedef int(WSAAPI * wsapoll_fn)(LPWSAPOLLFD, ULONG, INT);
    int e = hook(n, n ? (plat_sock)p[0].fd : PLAT_BAD_SOCK);
    if (e) {
        WSASetLastError(e);
        return SOCKET_ERROR;
    }
    for (ULONG i = 0; i < n && (plat_sock)p[0].fd == atomic_load(&watch); i++) see((plat_sock)p[i].fd);
    if (n && atomic_load(&report)) {
        p[0].revents = (SHORT)atomic_load(&report);
        return 1;
    }
    FARPROC f = GetProcAddress(GetModuleHandleA("ws2_32.dll"), "WSAPoll");
    if (!f) abort();
    return ((wsapoll_fn)(void *)f)(p, n, timeout);
}

#else
#define ERR_TRANSIENT ENOMEM
#define ERR_INVALID   EINVAL
#define ERR_FAULT     EFAULT

int poll(struct pollfd *p, nfds_t n, int timeout)
{
    int e = hook(n, n ? p[0].fd : PLAT_BAD_SOCK);
    if (e) {
        errno = e;
        return -1;
    }
    for (nfds_t i = 0; i < n && p[0].fd == atomic_load(&watch); i++) see(p[i].fd);
    struct timespec ts = { timeout / 1000, (timeout % 1000) * 1000000L };
    return ppoll(p, n, timeout < 0 ? NULL : &ts, NULL);
}

/* And the nanosleep: this thread's next sleep is interrupted (EINTR) with intr_ms left. */
static _Thread_local long intr_ms;
static _Thread_local int sleeps;
static _Thread_local long slept_ms; /* what the last one asked for */

int nanosleep(const struct timespec *req, struct timespec *rem)
{
    sleeps++;
    slept_ms = req->tv_sec * 1000 + req->tv_nsec / 1000000;
    if (intr_ms) {
        if (rem) *rem = (struct timespec){ 0, intr_ms * 1000000L };
        intr_ms = 0;
        errno = EINTR;
        return -1;
    }
    int e = clock_nanosleep(CLOCK_MONOTONIC, 0, req, rem);
    if (e) errno = e;
    return e ? -1 : 0;
}
#endif

static void poll_fail(int err, int count)
{
    atomic_store(&fail_left, 0);
    atomic_store(&fail_err, err);
    atomic_store(&fail_left, count);
}

/* ---- helpers ---------------------------------------------------------- */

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

static int wait_for(atomic_int *v, int at_least, uint32_t ms)
{
    for (uint64_t end = plat_mono_ms() + ms; plat_mono_ms() < end; sleep_ms(2))
        if (atomic_load(v) >= at_least) return 1;
    return atomic_load(v) >= at_least;
}

/* How many watched polls there are in ms. A loop that waits makes one per 10 ms; one that
 * spins makes thousands. */
static int polls_in(uint32_t ms)
{
    int before = atomic_load(&polls);
    sleep_ms(ms);
    return atomic_load(&polls) - before;
}
#define SPIN_MS  300
#define SPIN_MAX 100

static const uint8_t LO[4] = { 127, 0, 0, 1 };

static plat_sock lo_sock(void)
{
    plat_sock s = plat_udp_open();
    if (s != PLAT_BAD_SOCK && plat_udp_bind4(s, LO, 0) != 0) {
        plat_sock_close(s);
        s = PLAT_BAD_SOCK;
    }
    return s;
}

static void on_found(void *ud, const snc_found *f)
{
    (void)ud;
    (void)f;
}

/* A browse over one loopback socket, so that it needs no network. */
static int discover(snc_ctx *ctx, uint32_t ms)
{
    plat_sock s = lo_sock();
    if (s == PLAT_BAD_SOCK) return SNC_ENOMEM;
    const char *name = "lo";
    snc_test_discover_socks(ctx, &s, &name, 1, 0, 5353);
    int rc = snc_discover(ctx, ms, on_found, NULL);
    plat_sock_close(s);
    return rc;
}

/* Wait for the context to end: discovery returns SNC_EIO. */
static int ends(snc_ctx *ctx, uint32_t ms)
{
    for (uint64_t end = plat_mono_ms() + ms; plat_mono_ms() < end; sleep_ms(5))
        if (discover(ctx, 10) == SNC_EIO) return 1;
    return 0;
}

typedef struct {
    atomic_int dead, reason;
} evrec;

static void on_event(void *ud, snc_device *d, int ev, int reason)
{
    evrec *e = ud;
    (void)d;
    if (ev != SNC_EV_SESSION_DEAD) return;
    atomic_store(&e->reason, reason);
    atomic_fetch_add(&e->dead, 1);
}

typedef struct {
    fake_dev *fake;
    snc_device *dev;
    evrec ev;
} session;

static int session_up(session *s, snc_ctx *ctx)
{
    fake_cfg cfg;
    memset(s, 0, sizeof *s);
    memset(&cfg, 0, sizeof cfg);
    memset(cfg.psk, 0x11, sizeof cfg.psk);
    for (int i = 0; i < 8; i++) cfg.device_id[i] = (uint8_t)(i + 1);
    snc_test_skip_source_check(ctx);
    s->fake = fake_start(&cfg);
    if (!s->fake) return -1;
    snc_connect_opts o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.addr = "127.0.0.1";
    o.port = fake_port(s->fake);
    memcpy(o.device_id, cfg.device_id, 8);
    memcpy(o.psk, cfg.psk, sizeof o.psk);
    o.timeout_ms = 10000;
    if (snc_connect(ctx, &o, &s->dev) != SNC_OK) return -1;
    return snc_set_event_cb(s->dev, on_event, &s->ev) == SNC_OK ? 0 : -1;
}

static void session_down(session *s)
{
    snc_close(s->dev);
    fake_stop(s->fake);
}

typedef struct {
    snc_device *dev;
    int rc;
} ping_arg;

static void ping_thread(void *p)
{
    ping_arg *a = p;
    a->rc = snc_ping(a->dev, 60000);
}

static snc_ctx *ctx_up(void)
{
    snc_ctx *ctx = snc_ctx_new(NULL);
    if (ctx) atomic_store(&watch, snc_test_wake_sock(ctx));
    return ctx;
}

/* ---- failing polls ---------------------------------------------------- */

/* Claim 1. */
static int poll_issue2_one_failure_keeps_context(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    poll_fail(ERR_TRANSIENT, 1);
    CHECK(wait_for(&failed, 1, 2000));
    CHECK(discover(ctx, 50) == SNC_OK);
    CHECK(discover(ctx, 50) == SNC_OK);
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 2. */
static int poll_issue2_one_failure_keeps_session(void)
{
    session s;
    snc_ctx *ctx = ctx_up();
    CHECK(ctx && session_up(&s, ctx) == 0);
    poll_fail(ERR_TRANSIENT, 1);
    CHECK(wait_for(&failed, 1, 2000));
    CHECK(snc_ping(s.dev, 2000) == SNC_OK);
    CHECK(atomic_load(&s.ev.dead) == 0);
    session_down(&s);
    snc_ctx_free(ctx);
    return 0;
}

/* Claims 2 and 3: a session also outlives a failure that lasts, and ends by its own timer. */
static int poll_issue2_session_timers_run_during_failure(void)
{
    session s;
    snc_ctx *ctx = ctx_up();
    CHECK(ctx && session_up(&s, ctx) == 0);
    poll_fail(ERR_TRANSIENT, -1);
    CHECK(wait_for(&failed, 10, 2000));
    CHECK(snc_ping(s.dev, 2000) == SNC_OK);
    CHECK(atomic_load(&s.ev.dead) == 0);
    fake_set_silent(s.fake, 1);
    int base = fake_datagrams(s.fake);
    ping_arg a = { s.dev, 0 };
    plat_thread *t = plat_thread_start(ping_thread, &a);
    CHECK(t);
    /* The ping is on the wire (the silent device still counts it) before time moves. */
    uint64_t end = plat_mono_ms() + 5000;
    while ((!snc_test_head_sent(s.dev) || fake_datagrams(s.fake) == base) && plat_mono_ms() < end) sleep_ms(2);
    CHECK(snc_test_head_sent(s.dev) && fake_datagrams(s.fake) != base);
    snc_test_advance(ctx, 10001);
    plat_thread_join(t);
    CHECK(a.rc == SNC_ESESSION_DEAD);
    CHECK(wait_for(&s.ev.dead, 1, 5000));
    CHECK(atomic_load(&s.ev.reason) == SNC_END_LIVENESS);
    session_down(&s);
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 3 (guard). */
static int poll_issue2_lasting_failure_does_not_spin(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    poll_fail(ERR_TRANSIENT, -1);
    CHECK(wait_for(&failed, 1, 2000));
    CHECK(polls_in(SPIN_MS) <= SPIN_MAX);
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 3: nor does a context that has ended, when its own wait fails too. */
static int poll_issue2_ended_context_does_not_spin(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    atomic_store(&fail_empty, 1);
    poll_fail(ERR_FAULT, -1);
    CHECK(ends(ctx, 2000));
    CHECK(polls_in(SPIN_MS) <= SPIN_MAX);
    poll_fail(ERR_TRANSIENT, -1);
    CHECK(polls_in(SPIN_MS) <= SPIN_MAX);
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 4, with the error injected: no limit on how long it lasts. */
static int poll_issue2_long_failure_recovers(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    poll_fail(ERR_INVALID, 100);
    CHECK(wait_for(&failed, 100, 10000));
    CHECK(discover(ctx, 50) == SNC_OK);
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 5 (guard). */
static int poll_issue2_fault_ends_context(void)
{
    session s;
    snc_ctx *ctx = ctx_up();
    CHECK(ctx && session_up(&s, ctx) == 0);
    poll_fail(ERR_FAULT, 1);
    CHECK(ends(ctx, 2000));
    CHECK(wait_for(&s.ev.dead, 1, 2000));
    CHECK(atomic_load(&s.ev.reason) == SNC_END_INTERNAL);
    CHECK(snc_ping(s.dev, 500) == SNC_EIO);
    session_down(&s);
    snc_ctx_free(ctx);
    return 0;
}

/* plat_poll itself: a failure waits, leaves a valid socket not readable even with a
 * datagram queued, and is over when poll works again. */
static int poll_issue2_plat_poll_failure(void)
{
    plat_wake w;
    int rd = 7;
    CHECK(plat_net_init() == 0 && plat_wake_open(&w) == 0);
    atomic_store(&watch, w.rx);
    plat_wake_send(&w);
    CHECK(plat_poll(&w.rx, 1, 1000, &rd) == 1 && rd == 1);
    poll_fail(ERR_INVALID, 1);
    rd = 7;
    uint64_t t0 = plat_mono_ms();
    CHECK(plat_poll(&w.rx, 1, 100, &rd) == 0 && rd == 0);
    CHECK(plat_mono_ms() - t0 >= 90);
    rd = 7;
    CHECK(plat_poll(&w.rx, 1, 1000, &rd) == 1 && rd == 1);
    poll_fail(ERR_FAULT, 1);
    CHECK(plat_poll(&w.rx, 1, 10, &rd) == -1);
    plat_wake_close(&w);
    plat_net_cleanup();
    return 0;
}

/* ---- closed sockets --------------------------------------------------- */

/* plat_poll reports a closed socket readable, so that the read finds it unusable, and a
 * valid one beside it not. All closed is another shape: WSAPoll fails then. */
static int poll_issue2_plat_poll_closed_socket(void)
{
    uint8_t b[8];
    int rd[2] = { 7, 7 };
    CHECK(plat_net_init() == 0);
    plat_sock s[2] = { lo_sock(), lo_sock() };
    CHECK(s[0] != PLAT_BAD_SOCK && s[1] != PLAT_BAD_SOCK);
    CHECK(plat_poll(s, 2, 20, rd) == 0 && rd[0] == 0 && rd[1] == 0);
    plat_sock_close(s[0]);
    CHECK(plat_poll(s, 2, 20, rd) == 1 && rd[0] == 1 && rd[1] == 0);
    CHECK(plat_recv(s[0], b, sizeof b) == PLAT_ERR);
    plat_sock_close(s[1]);
    CHECK(plat_poll(s, 2, 20, rd) == 2 && rd[0] == 1 && rd[1] == 1);
    plat_net_cleanup();
    return 0;
}

#ifdef _WIN32
/* A failed WSAPoll over a closed and a valid socket: the closed one is found, whichever
 * error it was, and the valid one is left alone. */
static int poll_issue2_wsapoll_failure_finds_closed_socket(void)
{
    static const int errs[] = { WSAEINVAL, WSAENOTSOCK, WSAENOBUFS };
    CHECK(plat_net_init() == 0);
    plat_sock s[2] = { lo_sock(), lo_sock() };
    CHECK(s[0] != PLAT_BAD_SOCK && s[1] != PLAT_BAD_SOCK);
    plat_sock_close(s[1]);
    atomic_store(&watch, s[0]);
    for (size_t i = 0; i < sizeof errs / sizeof *errs; i++) {
        int rd[2] = { 7, 7 };
        poll_fail(errs[i], 1);
        CHECK(plat_poll(s, 2, 10, rd) == 1 && rd[0] == 0 && rd[1] == 1);
    }
    plat_sock_close(s[0]);
    plat_net_cleanup();
    return 0;
}

/* POLLHUP and POLLNVAL count as readable. WSAPoll reports no POLLHUP for a UDP socket, so
 * it is made up here. */
static int poll_issue2_wsapoll_revents_readable(void)
{
    static const int ev[] = { POLLHUP, POLLNVAL, POLLERR, POLLRDNORM };
    CHECK(plat_net_init() == 0);
    plat_sock s = lo_sock();
    CHECK(s != PLAT_BAD_SOCK);
    for (size_t i = 0; i < sizeof ev / sizeof *ev; i++) {
        int rd = 7;
        atomic_store(&report, ev[i]);
        CHECK(plat_poll(&s, 1, 10, &rd) == 1 && rd == 1);
        atomic_store(&report, POLLWRNORM);
        CHECK(plat_poll(&s, 1, 10, &rd) == 0 && rd == 0);
    }
    plat_sock_close(s);
    plat_net_cleanup();
    return 0;
}
#endif

/* Claim 6, on an idle context: the wake socket is polled alone. */
static int poll_issue2_closed_wake_ends_context(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    plat_sock_close(snc_test_wake_sock(ctx));
    sleep_ms(50);
    CHECK(polls_in(SPIN_MS) <= SPIN_MAX);
    /* It has ended by itself: nothing is polled any more. A browse would put a valid socket
     * in the set, so it must not be what brings this about. */
    CHECK(polls_in(SPIN_MS) == 0);
    CHECK(ends(ctx, 2000));
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 6, with a session: a valid socket is polled beside it. */
static int poll_issue2_closed_wake_ends_session(void)
{
    session s;
    snc_ctx *ctx = ctx_up();
    CHECK(ctx && session_up(&s, ctx) == 0);
    plat_sock_close(snc_test_wake_sock(ctx));
    CHECK(wait_for(&s.ev.dead, 1, 2000));
    CHECK(atomic_load(&s.ev.reason) == SNC_END_INTERNAL);
    CHECK(snc_ping(s.dev, 500) == SNC_EIO);
    CHECK(polls_in(SPIN_MS) <= SPIN_MAX);
    session_down(&s);
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 7. */
typedef struct {
    snc_ctx *ctx;
    atomic_int rc;
} browse_arg;

static void browse_thread(void *p)
{
    browse_arg *a = p;
    atomic_store(&a->rc, snc_discover(a->ctx, 3000, on_found, NULL));
}

static int poll_issue2_closed_discovery_socket_does_not_spin(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    plat_sock s[2] = { lo_sock(), lo_sock() };
    CHECK(s[0] != PLAT_BAD_SOCK && s[1] != PLAT_BAD_SOCK);
    const char *names[2] = { "lo", "lo2" };
    snc_test_discover_socks(ctx, s, names, 2, 1, 5353);
    browse_arg a = { ctx, 1 };
    plat_thread *t = plat_thread_start(browse_thread, &a);
    CHECK(t);
    atomic_store(&stale, s[0]);
    CHECK(wait_for(&stale_polls, 1, 2000)); /* it is polled until it is closed */
    plat_sock_close(s[0]);
    sleep_ms(200);
    int before = atomic_load(&stale_polls);
    CHECK(polls_in(SPIN_MS) <= SPIN_MAX);
    CHECK(atomic_load(&stale_polls) == before); /* nor is it, or a placeholder, polled again */
    CHECK(atomic_load(&a.rc) == 1); /* the browse is still running */
    plat_thread_join(t);
    CHECK(atomic_load(&a.rc) == SNC_OK);
    plat_sock_close(s[1]);
    CHECK(discover(ctx, 50) == SNC_OK);
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 7: only the closed socket leaves the poll set. */
static int poll_issue2_discovery_drops_only_the_closed_socket(void)
{
    static const char *const svc[] = { "_sled_s1._udp" };
    CHECK(plat_net_init() == 0);
    plat_sock bad = lo_sock(), good = lo_sock();
    CHECK(bad != PLAT_BAD_SOCK && good != PLAT_BAD_SOCK);
    snc_disc *d = disc_new(on_found, NULL, 0, 5353, svc, 1);
    CHECK(d);
    CHECK(disc_add_sock(d, bad, "a", 0) == 0 && disc_add_sock(d, good, "b", 0) == 0);
    disc_pump(d, plat_mono_ms());
    CHECK(disc_sock(d, 0) == bad && disc_sock(d, 1) == good);
    plat_sock_close(bad);
    disc_pump(d, plat_mono_ms());
    CHECK(disc_nsocks(d) == 2 && disc_sock(d, 0) == PLAT_BAD_SOCK && disc_sock(d, 1) == good);
    disc_pump(d, plat_mono_ms());
    CHECK(disc_sock(d, 1) == good);
    disc_free(d);
    plat_sock_close(good);
    plat_net_cleanup();
    return 0;
}

/* Claim 7 (guard): a closed device socket ends that session only, and does not spin. */
static int poll_issue2_closed_device_socket_ends_its_session(void)
{
    session a, b;
    snc_ctx *ctx = ctx_up();
    CHECK(ctx && session_up(&a, ctx) == 0 && session_up(&b, ctx) == 0);
    plat_sock_close(snc_test_dev_sock(a.dev));
    CHECK(wait_for(&a.ev.dead, 1, 2000));
    CHECK(atomic_load(&a.ev.reason) == SNC_END_INTERNAL);
    CHECK(polls_in(SPIN_MS) <= SPIN_MAX);
    CHECK(snc_ping(b.dev, 2000) == SNC_OK);
    CHECK(atomic_load(&b.ev.dead) == 0);
    CHECK(discover(ctx, 50) == SNC_OK);
    session_down(&b);
    snc_ctx_free(ctx);
    fake_stop(a.fake);
    return 0;
}

/* ---- POSIX only ------------------------------------------------------- */

#ifndef _WIN32
/* Claim 4: poll fails with EINVAL while it is given more descriptors than RLIMIT_NOFILE. */
static int poll_issue2_rlimit_recovers(void)
{
    struct rlimit old, zero;
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    CHECK(getrlimit(RLIMIT_NOFILE, &old) == 0);
    zero = old;
    zero.rlim_cur = 0;
    CHECK(setrlimit(RLIMIT_NOFILE, &zero) == 0);
    sleep_ms(100);
    CHECK(setrlimit(RLIMIT_NOFILE, &old) == 0);
    CHECK(discover(ctx, 50) == SNC_OK);
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 3: a signal does not cut the wait after a failure short; it goes on for what is
 * left of it. (Windows' Sleep has no such case.) */
static int poll_issue2_wait_resumes_after_signal(void)
{
    plat_sock s = lo_sock();
    int rd = 7;
    CHECK(s != PLAT_BAD_SOCK);
    atomic_store(&watch, s);
    poll_fail(ERR_INVALID, 1);
    sleeps = 0;
    intr_ms = 60;
    uint64_t t0 = plat_mono_ms();
    CHECK(plat_poll(&s, 1, 100, &rd) == 0 && rd == 0);
    CHECK(sleeps == 2 && slept_ms == 60);
    CHECK(plat_mono_ms() - t0 >= 55);
    plat_sock_close(s);
    return 0;
}

/* Put a pipe whose other end is closed at descriptor fd: poll reports POLLHUP alone. */
static int hung_up_pipe_at(int fd)
{
    int p[2];
    if (pipe(p) != 0 || dup2(p[0], fd) != fd) return -1;
    close(p[0]);
    close(p[1]);
    return 0;
}

/* Claim 8. */
static int poll_issue2_wake_reused_by_pipe_ends_context(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    CHECK(hung_up_pipe_at((int)snc_test_wake_sock(ctx)) == 0);
    sleep_ms(50);
    CHECK(polls_in(SPIN_MS) <= SPIN_MAX);
    CHECK(ends(ctx, 2000));
    snc_ctx_free(ctx);
    return 0;
}

/* Claim 6: the number of a wake socket found unusable is not closed with the context. */
static int poll_issue2_free_keeps_reused_wake_number(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    int fd = (int)snc_test_wake_sock(ctx);
    CHECK(hung_up_pipe_at(fd) == 0);
    CHECK(ends(ctx, 2000));
    snc_ctx_free(ctx);
    CHECK(fcntl(fd, F_GETFD) != -1); /* the pipe is still the test's */
    CHECK(close(fd) == 0);
    return 0;
}

/* Claim 6: a context whose wake socket is usable closes it (guard). */
static int poll_issue2_free_closes_wake(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    int fd = (int)snc_test_wake_sock(ctx);
    poll_fail(ERR_TRANSIENT, 1);
    CHECK(wait_for(&failed, 1, 2000));
    (void)discover(ctx, 20); /* makes the loop read the wake socket */
    snc_ctx_free(ctx);
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    return 0;
}

/* Claim 7: nor is the number of a discovery socket found unusable; a usable one is closed. */
static int poll_issue2_discovery_keeps_reused_number(void)
{
    static const char *const svc[] = { "_sled_s1._udp" };
    plat_sock bad = lo_sock(), good = lo_sock();
    CHECK(bad != PLAT_BAD_SOCK && good != PLAT_BAD_SOCK);
    snc_disc *d = disc_new(on_found, NULL, 0, 5353, svc, 1);
    CHECK(d);
    CHECK(disc_add_sock(d, bad, "a", 1) == 0 && disc_add_sock(d, good, "b", 1) == 0);
    CHECK(hung_up_pipe_at((int)bad) == 0);
    disc_pump(d, plat_mono_ms());
    disc_free(d);
    CHECK(fcntl((int)bad, F_GETFD) != -1);
    CHECK(fcntl((int)good, F_GETFD) == -1 && errno == EBADF);
    CHECK(close((int)bad) == 0);
    return 0;
}
#endif

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "poll_issue2_one_failure_keeps_context", poll_issue2_one_failure_keeps_context },
        { "poll_issue2_one_failure_keeps_session", poll_issue2_one_failure_keeps_session },
        { "poll_issue2_session_timers_run_during_failure", poll_issue2_session_timers_run_during_failure },
        { "poll_issue2_lasting_failure_does_not_spin", poll_issue2_lasting_failure_does_not_spin },
        { "poll_issue2_ended_context_does_not_spin", poll_issue2_ended_context_does_not_spin },
        { "poll_issue2_long_failure_recovers", poll_issue2_long_failure_recovers },
        { "poll_issue2_fault_ends_context", poll_issue2_fault_ends_context },
        { "poll_issue2_plat_poll_failure", poll_issue2_plat_poll_failure },
        { "poll_issue2_plat_poll_closed_socket", poll_issue2_plat_poll_closed_socket },
        { "poll_issue2_closed_wake_ends_context", poll_issue2_closed_wake_ends_context },
        { "poll_issue2_closed_wake_ends_session", poll_issue2_closed_wake_ends_session },
        { "poll_issue2_closed_discovery_socket_does_not_spin", poll_issue2_closed_discovery_socket_does_not_spin },
        { "poll_issue2_discovery_drops_only_the_closed_socket", poll_issue2_discovery_drops_only_the_closed_socket },
        { "poll_issue2_closed_device_socket_ends_its_session", poll_issue2_closed_device_socket_ends_its_session },
#ifdef _WIN32
        { "poll_issue2_wsapoll_failure_finds_closed_socket", poll_issue2_wsapoll_failure_finds_closed_socket },
        { "poll_issue2_wsapoll_revents_readable", poll_issue2_wsapoll_revents_readable },
#else
        { "poll_issue2_rlimit_recovers", poll_issue2_rlimit_recovers },
        { "poll_issue2_wait_resumes_after_signal", poll_issue2_wait_resumes_after_signal },
        { "poll_issue2_wake_reused_by_pipe_ends_context", poll_issue2_wake_reused_by_pipe_ends_context },
        { "poll_issue2_free_keeps_reused_wake_number", poll_issue2_free_keeps_reused_wake_number },
        { "poll_issue2_free_closes_wake", poll_issue2_free_closes_wake },
        { "poll_issue2_discovery_keeps_reused_number", poll_issue2_discovery_keeps_reused_number },
#endif
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
