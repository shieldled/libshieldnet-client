/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#include "plat.h"
#include "test_net.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c)                                                         \
    do {                                                                 \
        if (!(c)) {                                                      \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
            return 1;                                                    \
        }                                                                \
    } while (0)

static const uint8_t LO[4] = { 127, 0, 0, 1 };

/* The send that the library objects linked into this program call: this thread's next
 * send_left calls fail with send_err. */
static _Thread_local int send_err, send_left, send_calls;

static int send_fails(void)
{
    send_calls++;
    if (!send_left) return 0;
    send_left--;
    return 1;
}

#ifdef _WIN32
typedef int(WSAAPI * send_fn)(SOCKET, const char *, int, int);

static int WSAAPI send_hook(SOCKET s, const char *b, int n, int flags)
{
    if (send_fails()) {
        WSASetLastError(send_err);
        return SOCKET_ERROR;
    }
    FARPROC f = GetProcAddress(GetModuleHandleA("ws2_32.dll"), "send");
    if (!f) abort();
    return ((send_fn)(void *)f)(s, b, n, flags);
}

/* What a call goes through, send being dllimport. */
extern send_fn __imp_send;
send_fn __imp_send = send_hook;
#else
ssize_t send(int s, const void *b, size_t n, int flags)
{
    if (send_fails()) {
        errno = send_err;
        return -1;
    }
    return sendto(s, b, n, flags, NULL, 0);
}
#endif

/* Send errors: the pending ICMP ones, and some that are not. */
#ifdef _WIN32
static const int send_retry[] = { WSAECONNRESET, WSAENETRESET, WSAEHOSTUNREACH,
                                  WSAENETUNREACH, WSAEHOSTDOWN, WSAEMSGSIZE };
static const int send_other[] = { WSAEWOULDBLOCK, WSAENOBUFS, WSAEACCES, WSAEINVAL, WSAENOTSOCK };
#else
static const int send_retry[] = { ECONNREFUSED, EHOSTUNREACH, ENETUNREACH, EHOSTDOWN, ENOPROTOOPT,
#ifdef ENONET
                                  ENONET,
#endif
                                  EPROTO, EMSGSIZE };
static const int send_other[] = { EAGAIN, ENOBUFS, EACCES, EPERM, EINVAL, EBADF, ENOTSOCK };
#endif
#define N(a) (sizeof(a) / sizeof *(a))

typedef struct {
    plat_wake *w;
} waker_arg;

static void waker(void *p)
{
    waker_arg *a = p;
    uint64_t t0 = plat_mono_ms();
    while (plat_mono_ms() - t0 < 100) {
    }
    plat_wake_send(a->w);
}

static int plat_wake_interrupts_poll(void)
{
    plat_wake w;
    CHECK(plat_net_init() == 0);
    CHECK(plat_wake_open(&w) == 0);
    waker_arg a = { &w };
    uint64_t t0 = plat_mono_ms();
    plat_thread *t = plat_thread_start(waker, &a);
    CHECK(t);
    int rd = 0;
    int r = plat_poll(&w.rx, 1, 10000, &rd);
    uint64_t dt = plat_mono_ms() - t0;
    plat_thread_join(t);
    CHECK(r == 1);
    CHECK(rd == 1);
    CHECK(dt < 200);
    plat_wake_drain(&w);
    rd = 1;
    CHECK(plat_poll(&w.rx, 1, 0, &rd) == 0 && rd == 0);
    plat_wake_close(&w);
    plat_net_cleanup();
    return 0;
}

static int plat_wake_filters_strangers(void)
{
    plat_wake w;
    uint8_t ip[4], b[8];
    uint16_t port;
    int rd;
    CHECK(plat_wake_open(&w) == 0);
    CHECK(plat_udp_local4(w.rx, ip, &port) == 0);
    plat_sock x = plat_udp_open();
    CHECK(x != PLAT_BAD_SOCK && plat_udp_connect4(x, ip, port) == 0);
    CHECK(plat_send(x, "x", 1) == 1);
    CHECK(plat_poll(&w.rx, 1, 100, &rd) == 0 && rd == 0);
    CHECK(plat_recv(w.rx, b, sizeof b) == PLAT_NONE);
    plat_wake_send(&w);
    CHECK(plat_poll(&w.rx, 1, 1000, &rd) == 1 && rd == 1);
    plat_sock_close(x);
    plat_wake_close(&w);
    return 0;
}

static int plat_recv_errno_policy(void)
{
    static const int fatal[] = { EBADF, ENOTSOCK, EFAULT, EINVAL };
    static const int swallowed[] = { ENOPROTOOPT,
#ifdef ENONET
                                     ENONET,
#endif
                                     EMSGSIZE, ECONNREFUSED, EHOSTUNREACH, ETIMEDOUT, ENOBUFS };
    for (size_t i = 0; i < sizeof fatal / sizeof *fatal; i++) CHECK(plat_recv_errno_fatal(fatal[i]));
    for (size_t i = 0; i < sizeof swallowed / sizeof *swallowed; i++)
        CHECK(!plat_recv_errno_fatal(swallowed[i]));
    return 0;
}

static int plat_send_errno_policy(void)
{
    for (size_t i = 0; i < N(send_retry); i++) CHECK(plat_send_errno_retry(send_retry[i]));
    for (size_t i = 0; i < N(send_other); i++) CHECK(!plat_send_errno_retry(send_other[i]));
    return 0;
}

/* plat_send on b, whose next `left` sends fail with e. */
static long send_failing(plat_sock b, int e, int left)
{
    send_calls = 0;
    send_err = e;
    send_left = left;
    long r = plat_send(b, "x", 1);
    send_left = 0;
    return r;
}

static int plat_send_retries_once(void)
{
    uint8_t ip[4];
    uint16_t port;

    CHECK(plat_net_init() == 0);
    plat_sock a = plat_udp_open(), b = plat_udp_open();
    CHECK(a != PLAT_BAD_SOCK && plat_udp_bind4(a, LO, 0) == 0);
    CHECK(plat_udp_local4(a, ip, &port) == 0);
    CHECK(b != PLAT_BAD_SOCK && plat_udp_connect4(b, LO, port) == 0);
    for (size_t i = 0; i < N(send_retry); i++) {
        CHECK(send_failing(b, send_retry[i], 1) == 1 && send_calls == 2);
        CHECK(send_failing(b, send_retry[i], 5) == -1 && send_calls == 2);
    }
    for (size_t i = 0; i < N(send_other); i++)
        CHECK(send_failing(b, send_other[i], 1) == -1 && send_calls == 1);
#ifndef _WIN32
    CHECK(send_failing(b, EINTR, 3) == 1 && send_calls == 4);
#endif
    plat_sock_close(b);
    plat_sock_close(a);
    plat_net_cleanup();
    return 0;
}

static int plat_recv_hard_error_returns(void)
{
    int fds[2];
    uint8_t b[8];
#ifdef _WIN32
    /* A pipe's handle: a valid handle that is not a socket. */
    CHECK(_pipe(fds, 64, _O_BINARY) == 0);
    CHECK(plat_recv((plat_sock)_get_osfhandle(fds[0]), b, sizeof b) == PLAT_ERR);
#else
    CHECK(pipe(fds) == 0);
    CHECK(plat_recv((plat_sock)fds[0], b, sizeof b) == PLAT_ERR);
#endif
    CHECK(plat_recv((plat_sock)-1, b, sizeof b) == PLAT_ERR);
    close(fds[0]);
    close(fds[1]);
    return 0;
}

/* A persistent non-fatal errno must not hold plat_recv: it gives up after the cap. */
static int plat_recv_retry_bounded(void)
{
    uint8_t b[8];
    plat_sock s = plat_udp_open();
    CHECK(s != PLAT_BAD_SOCK);
    atomic_store(&plat_test_recv_injected, 0);
    atomic_store(&plat_test_recv_sock, s);
    atomic_store(&plat_test_recv_errno, ENOMEM);
    long r = plat_recv(s, b, sizeof b);
    int injected = atomic_load(&plat_test_recv_injected);
    atomic_store(&plat_test_recv_errno, 0);
    atomic_store(&plat_test_recv_sock, PLAT_BAD_SOCK);
    plat_sock_close(s);
    CHECK(r == PLAT_NONE);
    CHECK(injected == PLAT_RECV_RETRY_MAX);
    return 0;
}

/* plat_recv's next answer but PLAT_NONE, or PLAT_NONE after 2 s. */
static long recv_next(plat_sock s, uint8_t *b, size_t cap)
{
    long n;
    int rd;
    uint64_t end = plat_mono_ms() + 2000;
    do {
        (void)plat_poll(&s, 1, 100, &rd);
        n = plat_recv(s, b, cap);
    } while (n == PLAT_NONE && plat_mono_ms() < end);
    return n;
}

/* A datagram longer than the buffer is cut to it on POSIX and dropped on Windows, where
 * reading it fails with WSAEMSGSIZE. Neither is a PLAT_ERR, nothing is written past the
 * buffer, and the datagram behind it is read. */
static int plat_recv_oversize(void)
{
    enum { CAP = 2048 };
    static const size_t len[] = { CAP, CAP + 1, 65507 };
    static uint8_t out[65507], b[sizeof out];
    uint8_t ip[4];
    uint16_t port;
    int rd;
    memset(out, 0xA5, sizeof out);
    plat_sock rx = plat_udp_open(), tx = plat_udp_open();
    CHECK(rx != PLAT_BAD_SOCK && plat_udp_bind4(rx, LO, 0) == 0);
    CHECK(plat_udp_local4(rx, ip, &port) == 0);
    CHECK(tx != PLAT_BAD_SOCK && plat_udp_connect4(tx, LO, port) == 0);
    test_sock_big_buffers(rx);
    test_sock_big_buffers(tx);
    for (size_t i = 0; i < N(len); i++) {
        /* What the system itself does with it. */
        CHECK(plat_send(tx, out, len[i]) == (long)len[i]);
        CHECK(plat_poll(&rx, 1, 2000, &rd) == 1 && rd == 1);
        long n = recvfrom((int)rx, (char *)b, CAP, 0, NULL, NULL);
#ifdef _WIN32
        int e = WSAGetLastError();
        CHECK(len[i] > CAP ? n == SOCKET_ERROR && e == WSAEMSGSIZE : n == CAP);
#else
        CHECK(n == CAP);
#endif
        memset(b, 0, sizeof b);
        CHECK(plat_send(tx, out, len[i]) == (long)len[i]);
        CHECK(plat_send(tx, "ab", 2) == 2);
        n = recv_next(rx, b, CAP);
#ifdef _WIN32
        int dropped = len[i] > CAP;
#else
        int dropped = 0;
#endif
        if (!dropped) {
            CHECK(n == CAP);
            CHECK(memcmp(b, out, CAP) == 0);
            n = recv_next(rx, b, CAP);
        }
        CHECK(n == 2);
        CHECK(memcmp(b, "ab", 2) == 0);
        for (size_t k = CAP; k < sizeof b; k++) CHECK(b[k] == 0);
        CHECK(plat_recv(rx, b, CAP) == PLAT_NONE);
    }
    plat_sock_close(tx);
    plat_sock_close(rx);
    return 0;
}

static int has_prefix(const sn_prefix *p, size_t n, const uint8_t ip[4], int bits)
{
    for (size_t i = 0; i < n; i++)
        if (p[i].is_v4 && memcmp(p[i].a16 + 12, ip, 4) == 0 && (bits < 0 || p[i].bits == bits))
            return 1;
    return 0;
}

static int plat_local_prefixes_contains_self(void)
{
    uint8_t ip[4];
    if (test_routed_addr(ip) != 0) return 77; /* no routed interface here */
    size_t n;
    sn_prefix *p = plat_local_prefixes(&n);
    CHECK(p && n > 0);
    int ok = has_prefix(p, n, ip, -1);
    for (size_t i = 0; i < n; i++) {
        CHECK(p[i].bits >= 0 && p[i].bits <= 32);
        CHECK(p[i].a16[10] == 0xff && p[i].a16[11] == 0xff);
    }
    free(p);
    CHECK(ok);
    return 0;
}

static int plat_local_prefixes_all_ifaces(void)
{
    uint8_t ip[4];
    if (test_routed_addr(ip) != 0) return 77;
    size_t n;
    sn_prefix *p = plat_local_prefixes(&n);
    CHECK(p);
    int lo = has_prefix(p, n, LO, 8);
    int routed = has_prefix(p, n, ip, -1);
    free(p);
    CHECK(lo);
    CHECK(routed);
    return 0;
}

static int plat_icmp_ignored(void)
{
    uint8_t buf[64], ip[4];
    uint16_t dead_port, b_port;
    int rd;

    CHECK(plat_net_init() == 0);
    plat_sock a = plat_udp_open();
    CHECK(a != PLAT_BAD_SOCK && plat_udp_bind4(a, LO, 0) == 0);
    CHECK(plat_udp_local4(a, ip, &dead_port) == 0);
    plat_sock_close(a); /* now a closed local UDP port */

    plat_sock b = plat_udp_open();
    CHECK(b != PLAT_BAD_SOCK && plat_udp_connect4(b, LO, dead_port) == 0);
    CHECK(plat_send(b, "x", 1) == 1);
    /* The ICMP port-unreachable arrives asynchronously; give it time to be queued. */
    CHECK(plat_poll(&b, 1, 200, &rd) >= 0);
    CHECK(plat_recv(b, buf, sizeof buf) == PLAT_NONE);
    CHECK(plat_recv(b, buf, sizeof buf) == PLAT_NONE);

    /* The socket is still usable: a peer bound to the previously closed port reaches it. */
    CHECK(plat_udp_local4(b, ip, &b_port) == 0);
    plat_sock c = plat_udp_open();
    CHECK(c != PLAT_BAD_SOCK && plat_udp_bind4(c, LO, dead_port) == 0);
    CHECK(plat_udp_connect4(c, ip, b_port) == 0);
    CHECK(plat_send(c, "hello", 5) == 5);
    CHECK(plat_poll(&b, 1, 2000, &rd) == 1 && rd == 1);
    CHECK(plat_recv(b, buf, sizeof buf) == 5 && memcmp(buf, "hello", 5) == 0);
    CHECK(plat_recv(b, buf, sizeof buf) == PLAT_NONE);

    /* A connected socket filters every other peer. */
    plat_sock d = plat_udp_open();
    CHECK(d != PLAT_BAD_SOCK && plat_udp_bind4(d, LO, 0) == 0);
    CHECK(plat_udp_connect4(d, ip, b_port) == 0);
    CHECK(plat_send(d, "stranger", 8) == 8);
    CHECK(plat_poll(&b, 1, 100, &rd) == 0 && rd == 0);
    CHECK(plat_recv(b, buf, sizeof buf) == PLAT_NONE);

    plat_sock_close(b);
    plat_sock_close(c);
    plat_sock_close(d);
    plat_net_cleanup();
    return 0;
}

static int plat_send_after_icmp(void)
{
    uint8_t ip[4];
    uint16_t dead_port;
    int rd;

    CHECK(plat_net_init() == 0);
    plat_sock a = plat_udp_open();
    CHECK(a != PLAT_BAD_SOCK && plat_udp_bind4(a, LO, 0) == 0);
    CHECK(plat_udp_local4(a, ip, &dead_port) == 0);
    plat_sock_close(a); /* now a closed local UDP port */

    plat_sock b = plat_udp_open();
    CHECK(b != PLAT_BAD_SOCK && plat_udp_connect4(b, LO, dead_port) == 0);
    CHECK(plat_send(b, "x", 1) == 1);
    CHECK(plat_poll(&b, 1, 200, &rd) >= 0);
    CHECK(plat_send(b, "y", 1) == 1);
    plat_sock_close(b);
    plat_net_cleanup();
    return 0;
}

static int plat_mdns_select_filter(void)
{
    const unsigned UM = PLAT_IF_UP | PLAT_IF_MULTICAST;
    const plat_ifaddr a[9] = {
        { "snct0", 0, UM, { 10, 1, 0, 1 }, { 0 }, 0 },
        { "snct1", 0, UM | PLAT_IF_LOOPBACK, { 10, 2, 0, 1 }, { 0 }, 0 },
        { "snct2", 0, UM | PLAT_IF_P2P, { 10, 3, 0, 1 }, { 0 }, 0 },
        { "snct3", 0, PLAT_IF_UP, { 10, 4, 0, 1 }, { 0 }, 0 },
        { "snct4", 0, PLAT_IF_MULTICAST, { 10, 5, 0, 1 }, { 0 }, 0 },
        { "snct0", 0, UM, { 10, 1, 0, 2 }, { 0 }, 0 },          /* no index: told apart by name */
        { "lo", 7, UM, { 10, 9, 0, 1 }, { 0 }, 0 },
        { "lo:1", 7, UM, { 10, 9, 0, 2 }, { 0 }, 0 },           /* an alias: the same index */
        { "snct7", 0, UM, { 10, 1, 0, 7 }, { 0 }, 0 },
    };
    plat_iface out[9];
    memset(out, 0, sizeof out);
    size_t n = plat_mdns_select(a, 9, out);
    CHECK(n == 3);
    CHECK(strcmp(out[0].name, "snct0") == 0 && memcmp(out[0].ip, (uint8_t[]){ 10, 1, 0, 1 }, 4) == 0);
    CHECK(strcmp(out[1].name, "lo") == 0 && memcmp(out[1].ip, (uint8_t[]){ 10, 9, 0, 1 }, 4) == 0);
    CHECK(out[1].index == 7);
    CHECK(strcmp(out[2].name, "snct7") == 0 && memcmp(out[2].ip, (uint8_t[]){ 10, 1, 0, 7 }, 4) == 0);
    return 0;
}

static int plat_onlink_prefixes(void)
{
    const unsigned UM = PLAT_IF_UP | PLAT_IF_MULTICAST;
    const plat_ifaddr a[] = {
        { "lo", 1, PLAT_IF_UP | PLAT_IF_LOOPBACK, { 127, 0, 0, 1 }, { 127, 0, 0, 1 }, 8 },
        { "lo", 1, PLAT_IF_UP | PLAT_IF_LOOPBACK, { 10, 50, 0, 1 }, { 10, 50, 0, 1 }, 24 },
        { "lo", 1, PLAT_IF_UP | PLAT_IF_LOOPBACK, { 200, 50, 0, 1 }, { 200, 50, 0, 1 }, 24 },
        { "eth0", 2, UM, { 192, 168, 1, 5 }, { 192, 168, 1, 5 }, 24 },
        { "eth0:1", 2, UM, { 10, 9, 8, 1 }, { 10, 9, 8, 1 }, 22 },    /* a second prefix, an alias label */
        { "eth1", 3, UM, { 172, 16, 0, 1 }, { 172, 16, 0, 1 }, 16 },
        { "veth", 4, UM, { 10, 1, 1, 1 }, { 10, 2, 2, 8 }, 29 },      /* peer 10.2.2.8/29 */
        { "pair", 8, UM, { 10, 6, 0, 0 }, { 10, 6, 1, 1 }, 31 },
        { "one", 9, UM, { 10, 6, 2, 1 }, { 10, 6, 3, 1 }, 32 },
        { "host", 5, UM, { 203, 0, 113, 7 }, { 203, 0, 113, 7 }, 32 },
        { "all", 6, UM, { 198, 51, 100, 1 }, { 198, 51, 100, 1 }, 0 },
        { "noidx", 0, UM, { 169, 254, 3, 4 }, { 169, 254, 3, 4 }, 16 },
    };
    const size_t n = sizeof a / sizeof *a;
    const struct {
        unsigned    index;
        const char *name;
        uint8_t     src[4];
        int         want;
    } t[] = {
        { 2, "eth0", { 192, 168, 1, 200 }, 1 },
        { 2, "eth0", { 192, 168, 0, 200 }, 0 },  /* the bit below the prefix */
        { 2, "eth0", { 192, 168, 2, 200 }, 0 },
        { 2, "eth0", { 10, 9, 8, 77 }, 1 },      /* the alias's prefix, matched by index */
        { 2, "eth0", { 10, 9, 11, 255 }, 1 },    /* the last address of a /22 */
        { 2, "eth0", { 10, 9, 12, 0 }, 0 },      /* the first one after it */
        { 2, "eth0", { 10, 9, 7, 255 }, 0 },
        { 2, "eth0", { 172, 16, 9, 9 }, 0 },     /* another interface's prefix */
        { 3, "eth1", { 172, 16, 9, 9 }, 1 },
        { 3, "eth1", { 192, 168, 1, 200 }, 0 },
        { 3, "eth0", { 192, 168, 1, 200 }, 0 },  /* a known index wins over the name */
        { 2, "eth0", { 172, 16, 0, 1 }, 1 },     /* this host, by any of its addresses */
        { 2, "eth0", { 127, 0, 0, 9 }, 1 },      /* this host */
        { 2, "eth0", { 10, 50, 0, 1 }, 1 },      /* this host, by an address on lo */
        { 2, "eth0", { 10, 50, 0, 9 }, 0 },      /* a prefix on lo other than 127/8 is lo's alone */
        { 1, "lo", { 10, 50, 0, 9 }, 1 },
        { 2, "eth0", { 200, 50, 0, 9 }, 0 },
        { 2, "eth0", { 128, 0, 0, 1 }, 0 },
        { 99, "gone", { 127, 0, 0, 1 }, 1 },
        { 99, "gone", { 192, 168, 1, 200 }, 0 },
        { 2, "eth0", { 8, 8, 8, 8 }, 0 },
        { 2, "eth0", { 0, 0, 0, 0 }, 0 },
        { 4, "veth", { 10, 2, 2, 15 }, 1 },      /* the peer's prefix */
        { 4, "veth", { 10, 2, 2, 16 }, 0 },
        { 8, "pair", { 10, 6, 1, 0 }, 1 },
        { 9, "one", { 10, 6, 3, 1 }, 1 },
        { 9, "one", { 10, 6, 3, 2 }, 0 },
        { 4, "veth", { 10, 1, 1, 2 }, 0 },       /* the prefix is the peer's */
        { 4, "veth", { 10, 1, 1, 1 }, 1 },
        { 3, "eth1", { 10, 2, 2, 8 }, 0 },       /* a peer is not this host */
        { 5, "host", { 203, 0, 113, 7 }, 1 },
        { 5, "host", { 203, 0, 113, 6 }, 0 },
        { 6, "all", { 8, 8, 8, 8 }, 1 },
        { 0, "noidx", { 169, 254, 200, 1 }, 1 },
        { 0, "noidx", { 192, 168, 1, 200 }, 0 },
        { 0, "eth0", { 192, 168, 1, 200 }, 1 },  /* no index: by name */
        { 0, "", { 192, 168, 1, 200 }, 0 },
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        int got = plat_onlink(a, n, t[i].index, t[i].name, t[i].src);
        if (got != t[i].want) fprintf(stderr, "row %zu: got %d\n", i, got);
        CHECK(got == t[i].want);
    }
    CHECK(plat_onlink(NULL, 0, 2, "eth0", t[0].src) == 0);
    return 0;
}

/* The host's own list: every address of it is this host's, the prefix of each interface is
 * the one the OS reports, and an address of no prefix is off the link. */
static int plat_ifaddrs_prefixes(void)
{
    size_t n, np, nh;
    plat_ifaddr *a = plat_ifaddrs(&n);
    sn_prefix *p = plat_local_prefixes(&np);
    plat_ifaddr *h = test_host_addrs(&nh);
    CHECK(a && p && h && n > 0 && n == nh);
    for (size_t i = 0; i < nh; i++) {
        CHECK(memcmp(a[i].ip, h[i].ip, 4) == 0 && a[i].index == h[i].index && a[i].flags == h[i].flags);
        CHECK(strcmp(a[i].name, h[i].name) == 0);
        CHECK(plat_onlink(a, n, 0, "", h[i].ip));
        CHECK(a[i].bits <= 32);
    }
    size_t checked = 0;
    for (size_t i = 0; i < np; i++) { /* the same prefixes as plat_local_prefixes' */
        for (size_t j = 0; j < n; j++)
            if (memcmp(p[i].a16 + 12, a[j].ip, 4) == 0 && p[i].bits == (int)a[j].bits) {
                checked++;
                break;
            }
    }
    CHECK(checked == np && np > 0);
    const uint8_t off[4] = { 192, 0, 2, 77 }; /* TEST-NET-1 */
    CHECK(!plat_onlink(a, n, 0, "", off));
    for (size_t j = 0; j < n; j++) {
        if (a[j].bits < 8 || a[j].bits > 30 || a[j].index == 0) continue;
        uint8_t nb[4];
        memcpy(nb, a[j].peer, 4);
        nb[3] ^= 1; /* a neighbour, within the prefix */
        CHECK(plat_onlink(a, n, a[j].index, "", nb));
    }
    free(a);
    free(p);
    free(h);
    return 0;
}

/* plat_recv_from reports who sent the datagram, and zeros when there is none. */
static int plat_recv_from_sender(void)
{
    static const uint8_t lo[4] = { 127, 0, 0, 1 }, zero[4] = { 0 };
    plat_sock rx = plat_udp_open(), tx = plat_udp_open();
    uint8_t ip[4], b[8];
    uint16_t rport, tport;
    plat_from f = { { 9, 9, 9, 9 }, 9, 9 };
    CHECK(plat_udp_bind4(rx, lo, 0) == 0 && plat_udp_local4(rx, ip, &rport) == 0);
    CHECK(plat_udp_bind4(tx, lo, 0) == 0 && plat_udp_local4(tx, ip, &tport) == 0);
    CHECK(plat_recv_from(rx, b, sizeof b, &f) == PLAT_NONE);
    CHECK(memcmp(f.ip, zero, 4) == 0 && f.port == 0 && f.ifindex == 0);
    CHECK(plat_udp_connect4(tx, lo, rport) == 0 && plat_send(tx, "x", 1) == 1);
    int rd;
    CHECK(plat_poll(&rx, 1, 2000, &rd) == 1);
    CHECK(plat_recv_from(rx, b, sizeof b, &f) == 1);
    CHECK(memcmp(f.ip, lo, 4) == 0 && f.port == tport && f.ifindex == 0 && b[0] == 'x');
    plat_sock m = plat_mdns_open(lo);
    if (m != PLAT_BAD_SOCK) { /* lo without multicast: not checked */
        CHECK(plat_udp_local4(m, ip, &rport) == 0 && plat_udp_connect4(tx, lo, rport) == 0);
        CHECK(plat_send(tx, "y", 1) == 1 && plat_poll(&m, 1, 2000, &rd) == 1);
        CHECK(plat_recv_from(m, b, sizeof b, &f) == 1);
        CHECK(memcmp(f.ip, lo, 4) == 0 && f.port == tport && b[0] == 'y');
#ifndef _WIN32
        CHECK(f.ifindex != 0 && f.ifindex == if_nametoindex("lo"));
#endif
        plat_sock_close(m);
    }
    plat_sock_close(rx);
    plat_sock_close(tx);
    return 0;
}

/* plat_mdns_open: a bound, non-blocking socket that sends its multicast on the interface with
 * the address given, TTL 1 and looped back, and has joined 224.0.0.251 there. */
static int plat_mdns_open_socket(void)
{
    static const uint8_t lo[4] = { 127, 0, 0, 1 }, bogus[4] = { 192, 0, 2, 1 }; /* TEST-NET-1 */
    CHECK(plat_mdns_open(bogus) == PLAT_BAD_SOCK); /* no interface has it */
    plat_sock s = plat_mdns_open(lo), s2 = plat_mdns_open(lo);
    if (s == PLAT_BAD_SOCK || s2 == PLAT_BAD_SOCK) {
        fprintf(stderr, "cannot join 224.0.0.251 on lo: skipped\n");
        return 77;
    }
    uint8_t ip[4], b[8];
    uint16_t port, port2;
    CHECK(plat_udp_local4(s, ip, &port) == 0 && port != 0);
#ifdef _WIN32
    CHECK(memcmp(ip, lo, 4) == 0);
#else
    CHECK(memcmp(ip, "\0\0\0\0", 4) == 0); /* any address: the interface's may change */
#endif
    CHECK(plat_udp_local4(s2, ip, &port2) == 0 && port2 != 0 && port2 != port);
    CHECK(plat_recv(s, b, sizeof b) == PLAT_NONE); /* non-blocking */
    struct in_addr mif;
#ifdef _WIN32
    DWORD ttl = 9, loop = 9;
    int l = sizeof ttl;
#else
    unsigned char ttl = 9, loop = 9;
    socklen_t l = sizeof ttl;
#endif
    CHECK(getsockopt((int)s, IPPROTO_IP, IP_MULTICAST_TTL, (char *)&ttl, &l) == 0 && ttl == 1);
    l = sizeof loop;
    CHECK(getsockopt((int)s, IPPROTO_IP, IP_MULTICAST_LOOP, (char *)&loop, &l) == 0 && loop == 1);
    l = sizeof mif;
    CHECK(getsockopt((int)s, IPPROTO_IP, IP_MULTICAST_IF, (char *)&mif, &l) == 0);
    CHECK(memcmp(&mif, lo, 4) == 0);
    struct ip_mreq mq;
    static const uint8_t group[4] = { 224, 0, 0, 251 };
    memcpy(&mq.imr_multiaddr, group, 4);
    memcpy(&mq.imr_interface, lo, 4);
    /* Leaving works once: it had joined. */
    CHECK(setsockopt((int)s, IPPROTO_IP, IP_DROP_MEMBERSHIP, (const char *)&mq, sizeof mq) == 0);
    CHECK(setsockopt((int)s, IPPROTO_IP, IP_DROP_MEMBERSHIP, (const char *)&mq, sizeof mq) != 0);
#ifndef _WIN32
    CHECK(fcntl((int)s, F_GETFD) & FD_CLOEXEC);
#endif
    plat_sock_close(s);
    plat_sock_close(s2);
    return 0;
}

static int plat_mdns_ifaces_routed(void)
{
    uint8_t ip[4];
    plat_ifaddr r;
    if (test_routed_iface(ip, &r) != 0) return 77; /* no routed interface here */
    if (!(r.flags & PLAT_IF_UP) || !(r.flags & PLAT_IF_MULTICAST) ||
        (r.flags & (PLAT_IF_LOOPBACK | PLAT_IF_P2P)))
        return 77; /* the default route is not an mDNS interface (e.g. a VPN) */
    unsigned idx = r.index;
    size_t n;
    plat_iface *f = test_mdns_ifaces(&n);
    CHECK(f != NULL && idx != 0);
    int seen = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned fi = test_if_index(f[i].name);
        CHECK(f[i].ip[0] != 127);
        CHECK(f[i].index == fi);
        for (size_t j = 0; j < i; j++) CHECK(fi == 0 || test_if_index(f[j].name) != fi);
        if (fi == idx) seen++;
    }
    free(f);
    CHECK(seen == 1);
    return 0;
}

/* A condition variable and its deadline run on the same clock: a wait of 100 ms times out
 * after about 100 ms, not at once. */
static int plat_cond_wait_clock_matches(void)
{
    plat_mutex *m = plat_mutex_new();
    plat_cond *c = plat_cond_new();
    CHECK(m && c);
    uint64_t t0 = plat_mono_ms();
    plat_mutex_lock(m);
    while (!plat_cond_timedwait(c, m, 100)) {
    }
    plat_mutex_unlock(m);
    uint64_t dt = plat_mono_ms() - t0;
    plat_cond_free(c);
    plat_mutex_free(m);
    CHECK(dt >= 90);
    return 0;
}

#ifndef _WIN32
/* A UDP socket is not inherited by a child process, and on Linux never sends a datagram
 * that needs fragmenting. */
static int plat_udp_socket_options(void)
{
    plat_sock s = plat_udp_open();
    CHECK(s != PLAT_BAD_SOCK);
    int fl = fcntl((int)s, F_GETFD);
    CHECK(fl >= 0 && (fl & FD_CLOEXEC));
#ifdef __linux__
    int v = -1;
    socklen_t l = sizeof v;
    CHECK(getsockopt((int)s, IPPROTO_IP, IP_MTU_DISCOVER, &v, &l) == 0);
    CHECK(v == IP_PMTUDISC_PROBE);
#endif
    plat_sock_close(s);
    return 0;
}
#endif

#ifdef __linux__
/* The ICMP error that a send to a closed port leaves pending makes the socket readable. */
static int plat_poll_reports_pending_error(void)
{
    uint8_t ip[4];
    uint16_t port;
    plat_sock a = plat_udp_open(), b = plat_udp_open();
    CHECK(a != PLAT_BAD_SOCK && plat_udp_bind4(a, LO, 0) == 0);
    CHECK(plat_udp_local4(a, ip, &port) == 0);
    plat_sock_close(a);
    CHECK(b != PLAT_BAD_SOCK && plat_udp_connect4(b, LO, port) == 0);
    CHECK(plat_send(b, "x", 1) == 1);
    int rd = 0;
    int r = plat_poll(&b, 1, 2000, &rd);
    plat_sock_close(b);
    CHECK(r == 1 && rd == 1);
    return 0;
}
#endif

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "plat_wake_interrupts_poll", plat_wake_interrupts_poll },
        { "plat_local_prefixes_contains_self", plat_local_prefixes_contains_self },
        { "plat_local_prefixes_all_ifaces", plat_local_prefixes_all_ifaces },
        { "plat_wake_filters_strangers", plat_wake_filters_strangers },
        { "plat_recv_errno_policy", plat_recv_errno_policy },
        { "plat_send_errno_policy", plat_send_errno_policy },
        { "plat_send_retries_once", plat_send_retries_once },
        { "plat_recv_hard_error_returns", plat_recv_hard_error_returns },
        { "plat_recv_retry_bounded", plat_recv_retry_bounded },
        { "plat_recv_oversize", plat_recv_oversize },
        { "plat_icmp_ignored", plat_icmp_ignored },
        { "plat_send_after_icmp", plat_send_after_icmp },
        { "plat_mdns_select_filter", plat_mdns_select_filter },
        { "plat_mdns_ifaces_routed", plat_mdns_ifaces_routed },
        { "plat_onlink_prefixes", plat_onlink_prefixes },
        { "plat_ifaddrs_prefixes", plat_ifaddrs_prefixes },
        { "plat_recv_from_sender", plat_recv_from_sender },
        { "plat_mdns_open_socket", plat_mdns_open_socket },
        { "plat_cond_wait_clock_matches", plat_cond_wait_clock_matches },
#ifndef _WIN32
        { "plat_udp_socket_options", plat_udp_socket_options },
#endif
#ifdef __linux__
        { "plat_poll_reports_pending_error", plat_poll_reports_pending_error },
#endif
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
