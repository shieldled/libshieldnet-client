/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * A periodic signal on the I/O thread, POSIX only. The signal is blocked in every
 * thread but the one under test, so each one is handled there. A case that would wait for
 * as long as the signals last stops them after GIVE_UP_MS. The program supplies the poll
 * that the library objects linked into it call, so that a case can script it.
 */
#define _GNU_SOURCE /* ppoll */
#include "snc_proto.h"
#include "snc_test.h"
#include "fake_device.h"
#include "test_net.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

#define GIVE_UP_MS 4000
#define PROMPT_MS  2000 /* well below GIVE_UP_MS, for a loaded machine */

/* ---- the poll the library calls --------------------------------------- */

/* On this thread, the next script_left polls fail with EINTR after script_ms. */
static _Thread_local int script_left, script_ms;
static _Thread_local int script_err; /* then one fails with this error, if it is not 0 */
static _Thread_local int asked[8], nasked; /* the timeouts of the polls made on this thread */

int poll(struct pollfd *p, nfds_t n, int timeout)
{
    if (nasked < 8) asked[nasked] = timeout;
    nasked++;
    if (script_left > 0) {
        script_left--;
        struct timespec ts = { 0, script_ms * 1000000L };
        clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, NULL);
        errno = EINTR;
        return -1;
    }
    if (script_err) {
        errno = script_err;
        script_err = 0;
        return -1;
    }
    struct timespec ts = { timeout / 1000, (timeout % 1000) * 1000000L };
    return ppoll(p, n, timeout < 0 ? NULL : &ts, NULL);
}

/* And the nanosleep, which the wait after a failed poll is. */
static _Thread_local long slept_ms; /* what the last one on this thread asked for */

int nanosleep(const struct timespec *req, struct timespec *rem)
{
    slept_ms = req->tv_sec * 1000 + req->tv_nsec / 1000000;
    int e = clock_nanosleep(CLOCK_MONOTONIC, 0, req, rem);
    if (e) errno = e;
    return e ? -1 : 0;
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

static int64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static atomic_int handled;

static void on_alarm(int sig)
{
    (void)sig;
    atomic_fetch_add(&handled, 1);
}

static int mask_alarm(int how)
{
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    return pthread_sigmask(how, &s, NULL);
}

/* A SIGALRM to the process every us microseconds, or none (0). */
static int ticks(long us)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sa.sa_flags = SA_RESTART;
    struct itimerval it = { { 0, us }, { 0, us } };
    return sigaction(SIGALRM, &sa, NULL) == 0 && setitimer(ITIMER_REAL, &it, NULL) == 0 ? 0 : -1;
}

/* Run fn on a thread of its own, with the signals going, until it has set done; stop them
 * if it has not after GIVE_UP_MS, so that it can return. 1 if it returned within PROMPT_MS. */
static int prompt(void (*fn)(void *), void *arg, atomic_int *done, long us)
{
    if (ticks(us) != 0) return 0;
    plat_thread *t = plat_thread_start(fn, arg);
    if (!t) return 0;
    uint64_t t0 = plat_mono_ms();
    (void)wait_for(done, 1, GIVE_UP_MS);
    uint64_t took = plat_mono_ms() - t0;
    (void)ticks(0);
    plat_thread_join(t);
    return took < PROMPT_MS;
}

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

/* A context whose I/O thread takes SIGALRM; no thread created after it does. */
static snc_ctx *ctx_up(void)
{
    snc_ctx *ctx = snc_ctx_new(NULL);
    return ctx && mask_alarm(SIG_BLOCK) == 0 ? ctx : NULL;
}

typedef struct {
    fake_dev *fake;
    snc_device *dev;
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
    return snc_connect(ctx, &o, &s->dev) == SNC_OK ? 0 : -1;
}

typedef struct {
    snc_ctx *ctx;
    session *s;
    plat_sock sock;
    int rc, rd;
    uint64_t took;
    atomic_int done;
} job;

/* ---- plat_poll -------------------------------------------------------- */

static void poll_job(void *p)
{
    job *j = p;
    mask_alarm(SIG_UNBLOCK);
    uint64_t t0 = plat_mono_ms();
    j->rc = plat_poll(&j->sock, j->sock == PLAT_BAD_SOCK ? 0 : 1, 100, &j->rd);
    j->took = plat_mono_ms() - t0;
    atomic_store(&j->done, 1);
}

/* Claim 1: the wait ends on time while a signal comes more often than that. */
static int signal_issue9_poll_ends_on_time(void)
{
    CHECK(mask_alarm(SIG_BLOCK) == 0);
    job j = { .sock = lo_sock(), .rd = 7 };
    CHECK(j.sock != PLAT_BAD_SOCK);
    CHECK(prompt(poll_job, &j, &j.done, 2000));
    CHECK(j.rc == 0 && j.rd == 0 && j.took >= 100);
    CHECK(atomic_load(&handled) >= 5);
    plat_sock_close(j.sock);
    /* With no socket too: that is how the loop of an ended context waits. */
    job k = { .sock = PLAT_BAD_SOCK };
    CHECK(prompt(poll_job, &k, &k.done, 2000));
    CHECK(k.rc == 0 && k.took >= 100);
    return 0;
}

/* Claims 1 and 6: an interrupted poll is repeated with what is left of the wait, rounded
 * up, and at the end of it once more without a wait; a timeout of 0 stays 0 and a negative
 * one endless. */
static int signal_issue9_poll_repeated_with_rest(void)
{
    plat_sock s = lo_sock();
    CHECK(s != PLAT_BAD_SOCK);
    int rd = 7;

    script_left = 1;
    script_ms = 60;
    nasked = 0;
    int64_t t0 = mono_ns();
    CHECK(plat_poll(&s, 1, 200, &rd) == 0 && rd == 0);
    CHECK(mono_ns() - t0 >= 200 * 1000000LL);
    CHECK(nasked == 2 && asked[0] == 200);
    CHECK(asked[1] <= 141);

    /* A poll that then fails waits for what is left too, and not for the whole time again. */
    script_left = 1;
    script_ms = 60;
    script_err = ENOMEM;
    slept_ms = -1;
    t0 = mono_ns();
    CHECK(plat_poll(&s, 1, 200, &rd) == 0 && rd == 0);
    CHECK(mono_ns() - t0 >= 200 * 1000000LL);
    CHECK(slept_ms <= 141);

    /* Never more than was asked, so that the longest wait does not become an endless one. */
    script_left = 1;
    script_ms = 0;
    nasked = 0;
    CHECK(plat_poll(&s, 1, 5, &rd) == 0 && rd == 0);
    CHECK(nasked == 2 && asked[1] <= 5);

    script_left = 3;
    script_ms = 30;
    nasked = 0;
    CHECK(plat_poll(&s, 1, 50, &rd) == 0 && rd == 0);
    CHECK(nasked == 4 && asked[0] == 50);
    CHECK(asked[1] <= 21 && asked[2] == 0 && asked[3] == 0);

    script_left = 2;
    script_ms = 0;
    nasked = 0;
    CHECK(plat_poll(&s, 1, 0, &rd) == 0 && rd == 0);
    CHECK(nasked == 3 && asked[0] == 0 && asked[1] == 0 && asked[2] == 0);

    uint8_t ip[4];
    uint16_t port;
    plat_sock tx = plat_udp_open();
    CHECK(tx != PLAT_BAD_SOCK && plat_udp_local4(s, ip, &port) == 0);
    CHECK(plat_udp_connect4(tx, LO, port) == 0 && plat_send(tx, "x", 1) == 1);
    script_left = 2;
    nasked = 0;
    CHECK(plat_poll(&s, 1, -1, &rd) == 1 && rd == 1);
    CHECK(nasked == 3 && asked[1] == -1 && asked[2] == -1);
    script_left = 1;
    script_ms = 0;
    nasked = 0;
    CHECK(plat_poll(&s, 1, INT_MAX, &rd) == 1 && rd == 1);
    CHECK(nasked == 2 && asked[1] > 0);
    /* What is queued is reported even when the time is up. */
    script_left = 1;
    script_ms = 30;
    nasked = 0;
    CHECK(plat_poll(&s, 1, 20, &rd) == 1 && rd == 1);
    CHECK(nasked == 2 && asked[1] == 0);
    plat_sock_close(tx);
    plat_sock_close(s);
    return 0;
}

/* Claim 6 (guard): signals do not end the wait early. */
static int signal_issue9_wait_not_cut_short(void)
{
    plat_sock s = lo_sock();
    CHECK(s != PLAT_BAD_SOCK);
    CHECK(ticks(4300) == 0);
    int64_t shortest = INT64_MAX;
    for (int i = 0; i < 200; i++) {
        int rd = 7;
        int64_t t0 = mono_ns();
        int rc = plat_poll(&s, 1, 3, &rd);
        int64_t took = mono_ns() - t0;
        CHECK(rc == 0 && rd == 0);
        if (took < shortest) shortest = took;
        sleep_ms(1);
    }
    (void)ticks(0);
    CHECK(atomic_load(&handled) >= 5);
    CHECK(shortest >= 3 * 1000000LL);
    plat_sock_close(s);
    return 0;
}

static void send_job(void *p)
{
    job *j = p;
    sleep_ms(150);
    (void)plat_send(j->sock, "x", 1);
}

/* Claim 6 (guard): a descriptor that becomes readable ends the wait under signals. */
static int signal_issue9_readable_ends_wait(void)
{
    plat_sock rx = lo_sock();
    uint8_t ip[4];
    uint16_t port;
    job j = { .sock = plat_udp_open() };
    CHECK(rx != PLAT_BAD_SOCK && j.sock != PLAT_BAD_SOCK && plat_udp_local4(rx, ip, &port) == 0);
    CHECK(plat_udp_connect4(j.sock, LO, port) == 0);
    CHECK(mask_alarm(SIG_BLOCK) == 0);
    plat_thread *t = plat_thread_start(send_job, &j);
    CHECK(t);
    CHECK(mask_alarm(SIG_UNBLOCK) == 0 && ticks(2000) == 0);
    int rd = 7;
    uint64_t t0 = plat_mono_ms();
    int rc = plat_poll(&rx, 1, 10000, &rd);
    uint64_t took = plat_mono_ms() - t0;
    (void)ticks(0);
    plat_thread_join(t);
    CHECK(rc == 1 && rd == 1 && took < 5000);
    CHECK(atomic_load(&handled) >= 5);
    plat_sock_close(rx);
    plat_sock_close(j.sock);
    return 0;
}

/* ---- the I/O thread --------------------------------------------------- */

static void browse_job(void *p)
{
    job *j = p;
    j->rc = discover(j->ctx, 200);
    atomic_store(&j->done, 1);
}

/* Claim 2. */
static int signal_issue9_browse_ends_on_time(void)
{
    job j = { .ctx = ctx_up() };
    CHECK(j.ctx);
    CHECK(prompt(browse_job, &j, &j.done, 5000));
    CHECK(j.rc == SNC_OK);
    CHECK(atomic_load(&handled) >= 5);
    snc_ctx_free(j.ctx);
    return 0;
}

static void ping_job(void *p)
{
    job *j = p;
    j->rc = snc_ping(j->s->dev, 60000);
    atomic_store(&j->done, 1);
}

/* A silent device, a ping that has reached it, and the signals going. */
static int ping_unanswered(job *j, plat_thread **t)
{
    /* The device's own data is acknowledged by then: one resent would wake the loop. */
    sleep_ms(500);
    fake_set_silent(j->s->fake, 1);
    int base = fake_datagrams(j->s->fake);
    CHECK((*t = plat_thread_start(ping_job, j)) != NULL);
    uint64_t end = plat_mono_ms() + 5000;
    while ((!snc_test_head_sent(j->s->dev) || fake_datagrams(j->s->fake) == base) &&
           plat_mono_ms() < end)
        sleep_ms(2);
    CHECK(snc_test_head_sent(j->s->dev) && fake_datagrams(j->s->fake) != base);
    CHECK(ticks(2000) == 0);
    return 0;
}

/* Claim 3: a lost datagram is sent again. */
static int signal_issue9_lost_datagram_resent(void)
{
    session s;
    job j = { .ctx = ctx_up(), .s = &s };
    plat_thread *t;
    CHECK(j.ctx && session_up(&s, j.ctx) == 0);
    CHECK(ping_unanswered(&j, &t) == 0);
    sleep_ms(50);
    fake_set_silent(s.fake, 0);
    int in_time = wait_for(&j.done, 1, GIVE_UP_MS);
    (void)ticks(0);
    plat_thread_join(t);
    CHECK(in_time && j.rc == SNC_OK);
    CHECK(atomic_load(&handled) >= 5);
    snc_close(s.dev);
    snc_ctx_free(j.ctx);
    fake_stop(s.fake);
    return 0;
}

/* Claim 3: a session with unacknowledged data and no answer ends after 10 s (9 of them
 * skipped on the context's clock). */
static int signal_issue9_silent_session_ends(void)
{
    session s;
    job j = { .ctx = ctx_up(), .s = &s };
    plat_thread *t;
    CHECK(j.ctx && session_up(&s, j.ctx) == 0);
    CHECK(ping_unanswered(&j, &t) == 0);
    snc_test_advance(j.ctx, 9000);
    int in_time = wait_for(&j.done, 1, GIVE_UP_MS);
    (void)ticks(0);
    plat_thread_join(t);
    CHECK(in_time && j.rc == SNC_ESESSION_DEAD);
    CHECK(atomic_load(&handled) >= 5);
    snc_close(s.dev);
    snc_ctx_free(j.ctx);
    fake_stop(s.fake);
    return 0;
}

static void free_job(void *p)
{
    job *j = p;
    snc_ctx_free(j->ctx);
    atomic_store(&j->done, 1);
}

/* Claim 5. */
static int signal_issue9_free_ended_context(void)
{
    job j = { .ctx = ctx_up() };
    CHECK(j.ctx);
    atomic_store(&plat_test_recv_sock, snc_test_wake_sock(j.ctx));
    atomic_store(&plat_test_recv_errno, EBADF);
    int ended = 0;
    for (uint64_t end = plat_mono_ms() + 3000; !ended && plat_mono_ms() < end; sleep_ms(5))
        ended = discover(j.ctx, 10) == SNC_EIO;
    atomic_store(&plat_test_recv_errno, 0);
    atomic_store(&plat_test_recv_sock, PLAT_BAD_SOCK);
    CHECK(ended);
    CHECK(ticks(2000) == 0);
    CHECK(wait_for(&handled, 5, GIVE_UP_MS)); /* the loop waits under signals by now */
    CHECK(prompt(free_job, &j, &j.done, 2000));
    return 0;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "signal_issue9_poll_ends_on_time", signal_issue9_poll_ends_on_time },
        { "signal_issue9_poll_repeated_with_rest", signal_issue9_poll_repeated_with_rest },
        { "signal_issue9_wait_not_cut_short", signal_issue9_wait_not_cut_short },
        { "signal_issue9_readable_ends_wait", signal_issue9_readable_ends_wait },
        { "signal_issue9_browse_ends_on_time", signal_issue9_browse_ends_on_time },
        { "signal_issue9_lost_datagram_resent", signal_issue9_lost_datagram_resent },
        { "signal_issue9_silent_session_ends", signal_issue9_silent_session_ends },
        { "signal_issue9_free_ended_context", signal_issue9_free_ended_context },
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
