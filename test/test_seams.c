/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * The library against replaced functions (POSIX): a lock that stalls one thread, the
 * wipes of secrets, poll, and the interface list. The program supplies poll, getifaddrs and
 * freeifaddrs to the library objects linked into it, and the linker wraps plat_mutex_lock,
 * sodium_memzero, recvfrom, if_nametoindex and setsockopt (--wrap), each a pass-through unless a case arms it.
 */
#define _GNU_SOURCE /* ppoll, memmem, RTLD_NEXT */
#include "snc_proto.h"
#include "snc_test.h"
#include "fake_device.h"
#include "test_net.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/resource.h>
#include <time.h>

#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

/* ---- plat_mutex_lock: the calling thread's next lock waits for go ----------- */

static _Thread_local int stall;
static atomic_int entered, go;

static void sleep_ms(uint32_t ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

void __real_plat_mutex_lock(plat_mutex *m);
void __wrap_plat_mutex_lock(plat_mutex *m);
void __wrap_plat_mutex_lock(plat_mutex *m)
{
    if (stall) {
        stall = 0;
        atomic_store(&entered, 1);
        while (!atomic_load(&go)) sleep_ms(1);
    }
    __real_plat_mutex_lock(m);
}

/* ---- sodium_memzero: what is wiped, while recording ------------------------- */

static atomic_int recording;
static atomic_int cfg_wipes;    /* wipes of a sn_client_config that holds the PSK */
static atomic_int dev_wipes;    /* wipes of the device handle, more than DEV_MIN octets */
static atomic_int big_wipes;    /* wipes of more than BIG_MIN octets */
static atomic_intptr_t dev_ptr; /* the device handle */
static uint8_t psk[32];
#define DEV_MIN 14000
#define BIG_MIN 270000

void __real_sodium_memzero(void *p, size_t n);
void __wrap_sodium_memzero(void *p, size_t n);
void __wrap_sodium_memzero(void *p, size_t n)
{
    if (atomic_load(&recording)) {
        if (p && n == sizeof(sn_client_config) && memmem(p, n, psk, sizeof psk))
            atomic_fetch_add(&cfg_wipes, 1);
        if (p && (intptr_t)p == atomic_load(&dev_ptr) && n > DEV_MIN) atomic_fetch_add(&dev_wipes, 1);
        if (n > BIG_MIN) atomic_fetch_add(&big_wipes, 1);
    }
    __real_sodium_memzero(p, n);
}

/* ---- poll ------------------------------------------------------------------- */

/* Polls whose first socket is watch are counted. */
static atomic_intptr_t watch = PLAT_BAD_SOCK;
static atomic_int polls;      /* watched polls */
static atomic_int polls_wide; /* watched polls of two or more sockets */
static atomic_int eintr_left; /* watched polls that still fail with EINTR */
static atomic_int long_poll;  /* watched polls wait 3000 ms */

int poll(struct pollfd *p, nfds_t n, int timeout)
{
    if (n && p[0].fd == atomic_load(&watch)) {
        atomic_fetch_add(&polls, 1);
        if (n >= 2) atomic_fetch_add(&polls_wide, 1);
        if (atomic_load(&long_poll)) timeout = 3000;
        if (atomic_load(&eintr_left) > 0) {
            atomic_fetch_sub(&eintr_left, 1);
            errno = EINTR;
            return -1;
        }
    }
    struct timespec ts = { timeout / 1000, (timeout % 1000) * 1000000L };
    return ppoll(p, n, timeout < 0 ? NULL : &ts, NULL);
}

/* ---- getifaddrs: the case's list while armed, the host's otherwise ----------- */

static struct ifaddrs *fake_list;
static struct ifaddrs fa[4];
static struct sockaddr_in fa_ip[4], fa_mask[4];
static char fa_name[4][16];
static size_t fa_n;

int getifaddrs(struct ifaddrs **ifap)
{
    if (fake_list) {
        *ifap = fake_list;
        return 0;
    }
    int (*real)(struct ifaddrs **) = (int (*)(struct ifaddrs **))dlsym(RTLD_NEXT, "getifaddrs");
    return real ? real(ifap) : -1;
}

void freeifaddrs(struct ifaddrs *ifa)
{
    if (fake_list) return;
    void (*real)(struct ifaddrs *) = (void (*)(struct ifaddrs *))dlsym(RTLD_NEXT, "freeifaddrs");
    if (real) real(ifa);
}

static void fake_if(const char *name, const char *ip, const char *mask, unsigned flags)
{
    size_t i = fa_n++;
    memset(&fa[i], 0, sizeof fa[i]);
    snprintf(fa_name[i], sizeof fa_name[i], "%s", name);
    fa_ip[i].sin_family = fa_mask[i].sin_family = AF_INET;
    inet_pton(AF_INET, ip, &fa_ip[i].sin_addr);
    inet_pton(AF_INET, mask, &fa_mask[i].sin_addr);
    fa[i].ifa_name = fa_name[i];
    fa[i].ifa_flags = flags;
    fa[i].ifa_addr = (struct sockaddr *)&fa_ip[i];
    fa[i].ifa_netmask = (struct sockaddr *)&fa_mask[i];
    if (i) fa[i - 1].ifa_next = &fa[i];
}

/* ---- the kernel's addresses (RTM_GETADDR), setsockopt(IP_PKTINFO) and if_nametoindex, for
 * the cases that set these ---------------------------------------------------- */

static int nl_armed; /* recvfrom gives the records below in place of the kernel's */
static int nl_parts; /* datagrams given: 1, or 2 with the last record and the end in the second */
static int nl_end;   /* what ends the dump: NLMSG_DONE, NLMSG_ERROR, or 0 for a cut datagram */
static int nl_stray; /* another request's end comes first */
/* One thing wrong with what is given. */
static enum {
    NL_OK,
    NL_FOREIGN,    /* a dump's end from another process comes first */
    NL_EINTR,      /* the first reads are interrupted */
    NL_DONE_ERROR, /* the end carries an error */
    NL_INTR,       /* the records changed during the dump, every time */
    NL_INTR_ONCE,  /* ... during the first dump only */
    NL_LONG,       /* the last message is longer than the datagram */
    NL_SHORT,      /* a message shorter than a header comes first */
    NL_FAMILY,     /* the records are of another family */
    NL_PEER_LEN,   /* IFA_ADDRESS is 16 octets */
    NL_LOCAL_LEN   /* IFA_LOCAL is 16 octets */
} nl_fault;
static int nl_dumps, nl_reads;
static size_t nl_n, nl_given;
static struct {
    char    label[16];
    uint8_t local[4], address[4];
    int     has_address, bits;
    unsigned link;
} nl_rec[4];

static void nl_rec_add(const char *label, const char *local, const char *address, int bits)
{
    snprintf(nl_rec[nl_n].label, sizeof nl_rec[nl_n].label, "%s", label);
    inet_pton(AF_INET, local, nl_rec[nl_n].local);
    nl_rec[nl_n].has_address = address != NULL;
    if (address) inet_pton(AF_INET, address, nl_rec[nl_n].address);
    nl_rec[nl_n].link = 40 + (unsigned)nl_n;
    nl_rec[nl_n++].bits = bits;
}

static size_t nl_attr(uint8_t *b, int type, const void *v, size_t l)
{
    struct rtattr r = { (unsigned short)RTA_LENGTH(l), (unsigned short)type };
    memcpy(b, &r, sizeof r);
    memcpy(b + RTA_LENGTH(0), v, l);
    return RTA_ALIGN(RTA_LENGTH(l));
}

static size_t nl_msg(uint8_t *b, int type, const uint8_t *body, size_t l)
{
    struct nlmsghdr h;
    memset(&h, 0, sizeof h);
    h.nlmsg_len = (uint32_t)NLMSG_LENGTH(l);
    h.nlmsg_type = (uint16_t)(type < 0 ? -type : type); /* below 0: another request's */
    h.nlmsg_seq = type < 0 ? 7 : 1;
    memcpy(b, &h, sizeof h);
    memcpy(b + NLMSG_HDRLEN, body, l);
    return NLMSG_ALIGN(h.nlmsg_len);
}

ssize_t __real_recvfrom(int fd, void *buf, size_t cap, int flags, struct sockaddr *from, socklen_t *fl);
ssize_t __wrap_recvfrom(int fd, void *buf, size_t cap, int flags, struct sockaddr *from, socklen_t *fl);
ssize_t __wrap_recvfrom(int fd, void *buf, size_t cap, int flags, struct sockaddr *from, socklen_t *fl)
{
    if (!nl_armed || !(flags & MSG_TRUNC)) return __real_recvfrom(fd, buf, cap, flags, from, fl);
    uint8_t body[256], *b = buf;
    struct sockaddr_nl nl = { .nl_family = AF_NETLINK };
    size_t l = 0, last = 0, upto = nl_parts == 2 && nl_given == 0 ? nl_n - 1 : nl_n;
    int read = nl_reads++;
    memset(body, 0, sizeof body);
    if (nl_fault == NL_EINTR && read < 3) {
        errno = EINTR;
        return -1;
    }
    if (nl_fault == NL_FOREIGN && read == 0) {
        nl.nl_pid = 4242;
        l = nl_msg(b, NLMSG_DONE, body, 4);
        memcpy(from, &nl, sizeof nl);
        return (ssize_t)l;
    }
    memcpy(from, &nl, sizeof nl);
    if (nl_stray && nl_given == 0) l += nl_msg(b, -NLMSG_DONE, body, 4);
    if (nl_fault == NL_SHORT && nl_given == 0) {
        struct nlmsghdr h = { .nlmsg_len = 8, .nlmsg_type = NLMSG_NOOP, .nlmsg_seq = 1 };
        memcpy(b, &h, sizeof h);
        l += 8;
    }
    for (; nl_given < upto; nl_given++) {
        struct ifaddrmsg m;
        uint8_t wide[16] = { 0 };
        memset(&m, 0, sizeof m);
        memset(body, 0, sizeof body);
        m.ifa_family = nl_fault == NL_FAMILY ? AF_INET6 : AF_INET;
        m.ifa_prefixlen = (uint8_t)nl_rec[nl_given].bits;
        m.ifa_index = nl_rec[nl_given].link;
        memcpy(body, &m, sizeof m);
        size_t k = NLMSG_ALIGN(sizeof m);
        memcpy(wide, nl_rec[nl_given].address, 4);
        if (nl_rec[nl_given].has_address) k += nl_attr(body + k, IFA_ADDRESS, wide, nl_fault == NL_PEER_LEN ? 16 : 4);
        memcpy(wide, nl_rec[nl_given].local, 4);
        k += nl_attr(body + k, IFA_LOCAL, wide, nl_fault == NL_LOCAL_LEN ? 16 : 4);
        k += nl_attr(body + k, IFA_LABEL, nl_rec[nl_given].label, strlen(nl_rec[nl_given].label) + 1);
        last = l;
        l += nl_msg(b + l, RTM_NEWADDR, body, k);
        if (nl_fault == NL_INTR || (nl_fault == NL_INTR_ONCE && nl_dumps == 0))
            ((struct nlmsghdr *)(void *)(b + last))->nlmsg_flags |= NLM_F_DUMP_INTR;
    }
    if (upto < nl_n) return (ssize_t)l;
    nl_given = 0; /* for a dump asked for again */
    nl_dumps++;
    memset(body, 0, sizeof body);
    if (nl_fault == NL_DONE_ERROR) memcpy(body, &(int){ -EIO }, sizeof(int));
    last = l;
    l += nl_msg(b + l, nl_end ? nl_end : NLMSG_DONE, body, sizeof(struct nlmsgerr));
    if (nl_fault == NL_LONG) ((struct nlmsghdr *)(void *)(b + last))->nlmsg_len += 64;
    return nl_end ? (ssize_t)l : (ssize_t)cap + 1;
}

static int index_errno; /* if_nametoindex fails with this */
static int index_no_fd; /* if_nametoindex runs with no descriptor free */
static int index_err;   /* errno after that */

unsigned __real_if_nametoindex(const char *name);
unsigned __wrap_if_nametoindex(const char *name);
unsigned __wrap_if_nametoindex(const char *name)
{
    if (index_no_fd) {
        struct rlimit old, low;
        plat_sock s = plat_udp_open(); /* the lowest free number */
        if (s == PLAT_BAD_SOCK || getrlimit(RLIMIT_NOFILE, &old) != 0) return 0;
        low = old;
        low.rlim_cur = (rlim_t)s;
        plat_sock_close(s);
        if (setrlimit(RLIMIT_NOFILE, &low) != 0) return 0;
        errno = 0;
        unsigned i = __real_if_nametoindex(name);
        index_err = errno;
        (void)setrlimit(RLIMIT_NOFILE, &old);
        errno = index_err;
        return i;
    }
    if (!index_errno) return __real_if_nametoindex(name);
    errno = index_errno;
    return 0;
}

static int pktinfo_fails;

int __real_setsockopt(int fd, int level, int name, const void *v, socklen_t l);
int __wrap_setsockopt(int fd, int level, int name, const void *v, socklen_t l);
int __wrap_setsockopt(int fd, int level, int name, const void *v, socklen_t l)
{
    if (pktinfo_fails && level == IPPROTO_IP && name == IP_PKTINFO) {
        errno = ENOPROTOOPT;
        return -1;
    }
    return __real_setsockopt(fd, level, name, v, l);
}

static void arm_list(void) { fake_list = fa_n ? &fa[0] : NULL; }

static void disarm_list(void)
{
    fake_list = NULL;
    fa_n = 0;
}

/* ---- helpers ---------------------------------------------------------------- */

static int wait_for(atomic_int *v, int at_least, uint32_t ms)
{
    for (uint64_t end = plat_mono_ms() + ms; plat_mono_ms() < end; sleep_ms(2))
        if (atomic_load(v) >= at_least) return 1;
    return atomic_load(v) >= at_least;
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

typedef struct {
    atomic_int dead, closed;
} evrec;

static void on_event(void *ud, snc_device *d, int ev, int reason)
{
    evrec *e = ud;
    (void)d;
    (void)reason;
    if (ev == SNC_EV_SESSION_DEAD) atomic_fetch_add(&e->dead, 1);
    if (ev == SNC_EV_CLOSED) atomic_fetch_add(&e->closed, 1);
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
    memcpy(psk, cfg.psk, sizeof psk);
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

static snc_ctx *ctx_up(void)
{
    snc_ctx *ctx = snc_ctx_new(NULL);
    if (ctx) atomic_store(&watch, snc_test_wake_sock(ctx));
    return ctx;
}

/* ---- the cases -------------------------------------------------------------- */

typedef struct {
    snc_device *dev;
    int rc;
    atomic_int done;
} call_arg;

static void push_thread(void *p)
{
    call_arg *a = p;
    uint8_t px[80];
    memset(px, 0x20, sizeof px);
    stall = 1;
    a->rc = snc_push_frame(a->dev, 1, px, sizeof px, 0, 0);
    atomic_store(&a->done, 1);
}

static void close_thread(void *p)
{
    call_arg *a = p;
    snc_close(a->dev);
    atomic_store(&a->done, 1);
}

/* snc_close does not return, and the device is not freed, while a push is inside it; the
 * push, which started before the close and finishes after it, is refused. */
static int seam_close_waits_for_push(void)
{
    snc_ctx *ctx = ctx_up();
    session s;
    CHECK(ctx && session_up(&s, ctx) == 0);
    atomic_store(&entered, 0);
    atomic_store(&go, 0);
    call_arg pa = { s.dev, 0, 0 }, ca = { s.dev, 0, 0 };
    plat_thread *ta = plat_thread_start(push_thread, &pa);
    CHECK(ta);
    CHECK(wait_for(&entered, 1, 3000));
    plat_thread *tb = plat_thread_start(close_thread, &ca);
    CHECK(tb);
    CHECK(wait_for(&s.ev.closed, 1, 3000));
    sleep_ms(200);
    CHECK(!atomic_load(&ca.done));
    atomic_store(&go, 1);
    plat_thread_join(ta);
    plat_thread_join(tb);
    CHECK(pa.rc == SNC_ENOT_CONNECTED);
    CHECK(atomic_load(&ca.done));
    snc_ctx_free(ctx);
    fake_stop(s.fake);
    return 0;
}

/* snc_connect wipes its stack copy of the configuration, which holds the PSK. */
static int seam_wipes_psk_copy(void)
{
    snc_ctx *ctx = ctx_up();
    session s;
    CHECK(ctx);
    memset(psk, 0x11, sizeof psk);
    atomic_store(&cfg_wipes, 0);
    atomic_store(&recording, 1);
    int rc = session_up(&s, ctx);
    atomic_store(&recording, 0);
    CHECK(rc == 0);
    CHECK(atomic_load(&cfg_wipes) == 1);
    snc_close(s.dev);
    snc_ctx_free(ctx);
    fake_stop(s.fake);
    return 0;
}

/* The device handle and its buffer are each wiped, whole, by the time snc_ctx_free returns. */
static int seam_wipes_device(void)
{
    snc_ctx *ctx = ctx_up();
    session s;
    CHECK(ctx && session_up(&s, ctx) == 0);
    atomic_store(&dev_ptr, (intptr_t)s.dev);
    atomic_store(&dev_wipes, 0);
    atomic_store(&big_wipes, 0);
    atomic_store(&recording, 1);
    snc_close(s.dev);
    snc_ctx_free(ctx);
    atomic_store(&recording, 0);
    atomic_store(&dev_ptr, 0);
    fake_stop(s.fake);
    CHECK(atomic_load(&dev_wipes) == 1);
    CHECK(atomic_load(&big_wipes) == 1);
    return 0;
}

/* A signal during poll does not lose what is queued: the poll is repeated. */
static int seam_poll_eintr_keeps_data(void)
{
    plat_sock rx = lo_sock(), tx = plat_udp_open();
    CHECK(rx != PLAT_BAD_SOCK && tx != PLAT_BAD_SOCK);
    uint8_t ip[4];
    uint16_t port;
    CHECK(plat_udp_local4(rx, ip, &port) == 0);
    CHECK(plat_udp_connect4(tx, LO, port) == 0);
    CHECK(plat_send(tx, "x", 1) == 1);
    atomic_store(&watch, rx);
    atomic_store(&eintr_left, 3);
    int rd = 0;
    int rc = plat_poll(&rx, 1, 500, &rd);
    int left = atomic_load(&eintr_left);
    atomic_store(&watch, PLAT_BAD_SOCK);
    plat_sock_close(rx);
    plat_sock_close(tx);
    CHECK(rc == 1 && rd == 1);
    CHECK(left == 0);
    return 0;
}

/* A frame pushed while the loop sits in a long poll wakes it. */
static int seam_push_wakes_loop(void)
{
    snc_ctx *ctx = ctx_up();
    session s;
    CHECK(ctx && session_up(&s, ctx) == 0);
    atomic_store(&long_poll, 1);
    /* Settled: no watched poll for 500 ms, so the loop is in a long one. */
    int last = atomic_load(&polls);
    uint64_t since = plat_mono_ms(), end = since + 8000;
    while (plat_mono_ms() < end && plat_mono_ms() - since < 500) {
        sleep_ms(5);
        int c = atomic_load(&polls);
        if (c != last) {
            last = c;
            since = plat_mono_ms();
        }
    }
    CHECK(plat_mono_ms() - since >= 500);
    uint8_t px[80];
    memset(px, 0x20, sizeof px);
    CHECK(snc_push_frame(s.dev, 1, px, sizeof px, 0, 0) == SNC_OK);
    CHECK(wait_for(&polls, last + 1, 1500));
    atomic_store(&long_poll, 0);
    snc_close(s.dev);
    snc_ctx_free(ctx);
    fake_stop(s.fake);
    return 0;
}

typedef struct {
    snc_ctx *ctx;
    int rc;
    atomic_int done;
} browse_arg;

static void browse_thread(void *p)
{
    browse_arg *a = p;
    a->rc = snc_discover(a->ctx, 20000, on_found, NULL);
    atomic_store(&a->done, 1);
}

/* A browse in progress ends with SNC_EIO when the context dies under it. */
static int seam_browse_ends_with_context(void)
{
    snc_ctx *ctx = ctx_up();
    CHECK(ctx);
    plat_sock s = lo_sock();
    CHECK(s != PLAT_BAD_SOCK);
    const char *name = "lo";
    snc_test_discover_socks(ctx, &s, &name, 1, 0, 5353);
    browse_arg a = { ctx, 0, 0 };
    plat_thread *t = plat_thread_start(browse_thread, &a);
    CHECK(t);
    CHECK(wait_for(&polls_wide, 1, 3000)); /* the loop polls the browse socket */
    atomic_store(&plat_test_recv_sock, snc_test_wake_sock(ctx));
    atomic_store(&plat_test_recv_errno, EBADF);
    snc_test_advance(ctx, 0); /* a wake datagram, so the loop reads the broken socket */
    CHECK(wait_for(&a.done, 1, 3000));
    plat_thread_join(t);
    atomic_store(&plat_test_recv_errno, 0);
    atomic_store(&plat_test_recv_sock, PLAT_BAD_SOCK);
    CHECK(a.rc == SNC_EIO);
    plat_sock_close(s);
    snc_ctx_free(ctx);
    return 0;
}

/* The local prefixes leave out an entry whose mask has holes. */
static int seam_prefixes_skip_bad_mask(void)
{
    disarm_list();
    fake_if("snct0", "10.2.1.1", "255.0.255.0", IFF_UP);
    fake_if("snct1", "10.1.1.1", "255.255.255.0", IFF_UP);
    arm_list();
    size_t n;
    sn_prefix *p = plat_local_prefixes(&n);
    disarm_list();
    CHECK(p && n == 1);
    CHECK(p[0].is_v4 && p[0].bits == 24);
    CHECK(p[0].a16[12] == 10 && p[0].a16[13] == 1 && p[0].a16[14] == 1 && p[0].a16[15] == 1);
    free(p);
    return 0;
}

/* The local prefixes leave out an interface that is down. */
static int seam_prefixes_skip_down(void)
{
    disarm_list();
    fake_if("snct0", "10.3.1.1", "255.255.255.0", 0);
    fake_if("snct1", "10.1.1.1", "255.255.255.0", IFF_UP);
    arm_list();
    size_t n;
    sn_prefix *p = plat_local_prefixes(&n);
    disarm_list();
    CHECK(p && n == 1);
    CHECK(p[0].is_v4 && p[0].bits == 24);
    CHECK(p[0].a16[12] == 10 && p[0].a16[13] == 1 && p[0].a16[14] == 1 && p[0].a16[15] == 1);
    free(p);
    return 0;
}

static void no_emit(void *ud, const snc_found *f)
{
    (void)ud;
    (void)f;
}

/* An interface whose mask is missing, or not ones then zeros, has no prefix: only its own
 * address is on its link. */
static int seam_ifaddrs_bad_mask(void)
{
    static const uint8_t own[2][4] = { { 10, 2, 1, 1 }, { 10, 3, 1, 1 } };
    static const uint8_t next[2][4] = { { 10, 2, 1, 2 }, { 10, 3, 1, 2 } }, far[4] = { 8, 8, 8, 8 };
    plat_sock before = plat_udp_open();
    plat_sock_close(before);
    fake_if("snct0", "10.2.1.1", "255.0.255.0", IFF_UP);
    fake_if("snct1", "10.3.1.1", "255.255.255.0", IFF_UP);
    fa[1].ifa_netmask = NULL;
    arm_list();
    size_t n;
    plat_ifaddr *a = plat_ifaddrs(&n);
    disarm_list();
    CHECK(a && n == 2);
    plat_sock after = plat_udp_open();
    CHECK(after == before); /* no descriptor left open */
    plat_sock_close(after);
    for (int i = 0; i < 2; i++) {
        CHECK(a[i].bits == 32);
        CHECK(plat_onlink(a, n, 0, a[i].name, own[i]));
        CHECK(!plat_onlink(a, n, 0, a[i].name, next[i]));
        CHECK(!plat_onlink(a, n, 0, a[i].name, far));
    }
    free(a);
    return 0;
}

static struct sockaddr_in fa_brd[4];

/* One address in both lists, as the kernel gives it and as getifaddrs does. */
static void both(const char *label, const char *ip, const char *peer, int bits, const char *mask,
                 const char *brd)
{
    size_t i = fa_n;
    fake_if(label, ip, mask, IFF_UP | IFF_BROADCAST);
    fa_brd[i].sin_family = AF_INET;
    inet_pton(AF_INET, brd ? brd : peer ? peer : ip, &fa_brd[i].sin_addr);
    fa[i].ifa_dstaddr = (struct sockaddr *)&fa_brd[i];
    nl_rec_add(label, ip, peer ? peer : ip, bits);
}

static plat_ifaddr *both_read(size_t *n)
{
    arm_list();
    nl_armed = 1;
    nl_given = 0;
    nl_dumps = nl_reads = 0;
    plat_ifaddr *a = plat_ifaddrs(n);
    disarm_list();
    nl_armed = 0;
    nl_n = nl_given = 0;
    return a;
}

static int on(const plat_ifaddr *a, size_t n, const char *name, const char *src)
{
    uint8_t ip[4];
    inet_pton(AF_INET, src, ip);
    return plat_onlink(a, n, 0, name, ip);
}

/* An address with a peer has the peer's prefix, whatever its broadcast address, and one
 * without has its own: also when two entries have one label and one local address. */
static int seam_ifaddrs_peer(void)
{
    size_t n;
    nl_end = NLMSG_DONE;
    /* The order, a broadcast address on each, one or two datagrams, the kernel's list the other
     * way round, another request's answer before it. */
    for (int v = 0; v < 64; v++) {
        nl_stray = (v & 32) != 0;
        const char *brd1 = v & 2 ? "10.99.255.255" : NULL, *brd2 = v & 4 ? "10.1.0.255" : NULL;
        nl_parts = v & 8 ? 2 : 1;
        for (int k = 0; k < 2; k++) {
            if (k == (v & 1)) both("snct0", "10.1.0.2", "10.99.0.1", 32, "255.255.255.255", brd1);
            else both("snct0", "10.1.0.2", NULL, 24, "255.255.255.0", brd2);
        }
        if (v & 16) {
            nl_rec[2] = nl_rec[0];
            nl_rec[0] = nl_rec[1];
            nl_rec[1] = nl_rec[2];
        }
        plat_ifaddr *a = both_read(&n);
        CHECK(a && n == 2);
        CHECK(on(a, n, "snct0", "10.1.0.77") && on(a, n, "snct0", "10.99.0.1") && on(a, n, "snct0", "10.1.0.2"));
        CHECK(!on(a, n, "snct0", "10.99.0.2") && !on(a, n, "snct0", "10.1.1.2"));
        CHECK(!on(a, n, "snct0", "10.99.255.9") && !on(a, n, "snct1", "10.1.0.77"));
        free(a);
    }
    nl_parts = 1;
    nl_stray = 0;
    for (int v = 0; v < 2; v++) { /* three peers of one local address, or two, and another address between */
        both("snct0", "10.1.0.2", "10.99.0.1", 32, "255.255.255.255", "10.1.0.2");
        both("snct0", v ? "10.1.0.2" : "10.3.0.2", "10.97.0.1", 32, "255.255.255.255", "10.1.0.2");
        both("snct0", "10.1.0.2", "10.98.0.1", 32, "255.255.255.255", "10.1.0.2");
        nl_rec[3] = nl_rec[2]; /* the kernel: the last two the other way round */
        nl_rec[2] = nl_rec[1];
        nl_rec[1] = nl_rec[3];
        plat_ifaddr *a = both_read(&n);
        CHECK(a && n == 3 && on(a, n, "snct0", "10.97.0.1"));
        CHECK(on(a, n, "snct0", "10.98.0.1") && on(a, n, "snct0", "10.99.0.1"));
        for (size_t i = 0; i < n; i++)
            if (memcmp(a[i].ip, "\x0a\x03\x00\x02", 4) == 0)
                CHECK(memcmp(a[i].peer, "\x0a\x61\x00\x01", 4) == 0); /* its own record's */
        free(a);
    }
    for (int v = 0; v < 2; v++) { /* two peers on one local address, alike but for the peer */
        both("snct0", "10.1.0.2", v ? "10.99.0.1" : "10.98.0.1", 32, "255.255.255.255", "10.1.0.2");
        both("snct0", "10.1.0.2", v ? "10.98.0.1" : "10.99.0.1", 32, "255.255.255.255", "10.1.0.2");
        plat_ifaddr *a = both_read(&n);
        CHECK(a && n == 2 && on(a, n, "snct0", "10.98.0.1") && on(a, n, "snct0", "10.99.0.1"));
        CHECK(!on(a, n, "snct0", "10.1.0.3"));
        free(a);
    }
    for (int v = 0; v < 2; v++) { /* the kernel's order is not getifaddrs' */
        both("snct0", "10.7.0.1", "192.168.1.60", 24, "255.255.255.0", "10.7.255.255");
        both("snct1", "10.7.0.1", NULL, 24, "255.255.255.0", NULL);
        both("snct1", "10.8.0.1", NULL, 30, "255.255.255.252", "10.9.0.3");
        if (v) {
            nl_rec[3] = nl_rec[0];
            nl_rec[0] = nl_rec[2];
            nl_rec[2] = nl_rec[3];
        }
        plat_ifaddr *a = both_read(&n);
        CHECK(a && n == 3);
        CHECK(on(a, n, "snct0", "192.168.1.77") && !on(a, n, "snct0", "10.7.0.9"));
        CHECK(!on(a, n, "snct0", "10.7.255.9"));
        CHECK(on(a, n, "snct1", "10.7.0.9") && !on(a, n, "snct1", "192.168.1.77"));
        CHECK(on(a, n, "snct1", "10.8.0.2") && !on(a, n, "snct1", "10.9.0.1"));
        free(a);
    }
    return 0;
}

/* An address the kernel's list does not have, or has without an IFA_ADDRESS, keeps its own
 * prefix. */
static int seam_ifaddrs_no_record(void)
{
    size_t n;
    nl_end = NLMSG_DONE;
    nl_parts = 1;
    both("snct0", "10.1.0.2", NULL, 24, "255.255.255.0", NULL);
    both("snct1", "10.2.0.2", NULL, 24, "255.255.255.0", "10.2.255.255");
    nl_rec[0].has_address = 0;
    nl_n = 1;
    plat_ifaddr *a = both_read(&n);
    CHECK(a && n == 2 && on(a, n, "snct0", "10.1.0.9") && on(a, n, "snct1", "10.2.0.9"));
    CHECK(a[0].link == 40 && a[1].link == 0);
    CHECK(!on(a, n, "snct0", "0.0.0.9") && !on(a, n, "snct1", "10.2.255.9"));
    free(a);
    fake_if("snct0", "10.1.0.2", "255.255.255.0", IFF_UP); /* the kernel lists none */
    a = both_read(&n);
    CHECK(a && n == 1 && on(a, n, "snct0", "10.1.0.9"));
    free(a);
    return 0;
}

/* A list that cannot be read in full is none at all, and leaves no descriptor open. */
static int seam_ifaddrs_unreadable(void)
{
    size_t n = 9;
    plat_sock before = plat_udp_open();
    plat_sock_close(before);
    static const int idx[] = { EMFILE, ENFILE, ENOENT, ENOMEM, ENOBUFS, ENODEV, EPERM, EACCES };
    for (int v = 0; v < 10; v++) {
        both("snct0", "10.1.0.2", NULL, 24, "255.255.255.0", NULL);
        both("snct1", "10.2.0.2", NULL, 24, "255.255.255.0", NULL);
        nl_end = v == 0 ? NLMSG_ERROR : v == 1 ? 0 : NLMSG_DONE;
        nl_parts = 1;
        index_errno = v >= 2 ? idx[v - 2] : 0;
        plat_ifaddr *a = both_read(&n);
        index_errno = 0;
        /* A label that names no interface, or an index that may not be asked for, is no failure:
         * the interface is told by its name, and the one that has the address by its record. */
        CHECK((a != NULL) == (v >= 7));
        CHECK(n == (v >= 7 ? 2u : 0u));
        if (a) CHECK(a[0].index == 0 && on(a, n, "snct0", "10.1.0.9") && !on(a, n, "snct0", "10.2.0.9"));
        if (a) CHECK(a[0].link == 40 && a[1].link == 41); /* the kernel's */
        free(a);
        plat_sock after = plat_udp_open();
        CHECK(after == before);
        plat_sock_close(after);
    }
    return 0;
}

/* The interface that has an address is the one the kernel's record names; with no record, the
 * one the label names. An address's own index is its label's either way. */
static int seam_ifaddrs_link(void)
{
    size_t n;
    unsigned lo = __real_if_nametoindex("lo");
    CHECK(lo != 0);
    nl_end = NLMSG_DONE;
    nl_parts = 1;
    both("snctvip", "10.1.0.2", NULL, 24, "255.255.255.0", NULL); /* a label that names no interface */
    both("lo", "10.2.0.2", NULL, 24, "255.255.255.0", NULL);
    both("lo", "10.3.0.2", NULL, 24, "255.255.255.0", NULL);
    nl_n = 2;
    plat_ifaddr *a = both_read(&n);
    CHECK(a && n == 3);
    CHECK(a[0].index == 0 && a[0].link == 40);
    CHECK(a[1].index == lo && a[1].link == 41);
    CHECK(a[2].index == lo && a[2].link == lo);
    uint8_t src[4] = { 10, 1, 0, 9 };
    CHECK(plat_onlink(a, n, 40, NULL, src) && !plat_onlink(a, n, 41, NULL, src));
    CHECK(!plat_onlink(a, n, lo, NULL, src) && !plat_onlink(a, n, lo, "", src));
    src[1] = 2;
    CHECK(plat_onlink(a, n, 41, NULL, src) && plat_onlink(a, n, lo, "", src));
    free(a);
    return 0;
}

/* Where the index of an interface may not be asked for, an answer from its prefix is taken when
 * the kernel's record has the address on the interface it arrives on (here lo). With no record
 * for it, another address of that interface must have the source on its link. A source off the
 * link is dropped either way. */
static int seam_disc_index_denied(void)
{
    enum { NONE, HERE, ELSEWHERE };
    static const struct {
        const char *ip, *ip2; /* /8 */
        int record, record2, taken;
    } t[] = {
        { "127.8.8.8", NULL, HERE, NONE, 1 },      { "127.8.8.8", NULL, ELSEWHERE, NONE, 0 },
        { "127.8.8.8", NULL, NONE, NONE, 0 },      { "10.1.0.2", NULL, HERE, NONE, 0 },
        { "10.1.0.2", NULL, NONE, NONE, 0 },       { "127.8.8.8", "127.8.8.9", NONE, HERE, 1 },
        { "127.8.8.8", "10.1.0.2", NONE, HERE, 0 }, { "10.1.0.2", "127.8.8.9", NONE, HERE, 0 },
        { "127.8.8.8", "127.8.8.9", NONE, ELSEWHERE, 0 },
    };
    static const char *const svc[] = { "_sled_s1._udp" };
    /* one answer: A, name "x", 10.0.0.9 */
    static const uint8_t ans[] = { 0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 'x', 0,
                                   0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 10, 0, 0, 9 };
    unsigned lo = __real_if_nametoindex("lo");
    CHECK(lo != 0);
    nl_end = NLMSG_DONE;
    nl_parts = 1;
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        plat_sock s = plat_mdns_open(LO), x = plat_udp_open();
        uint8_t any[4];
        uint16_t port, xport;
        CHECK(s != PLAT_BAD_SOCK && plat_udp_local4(s, any, &port) == 0);
        CHECK(x != PLAT_BAD_SOCK && plat_udp_bind4(x, LO, 0) == 0 && plat_udp_local4(x, any, &xport) == 0);
        snc_disc *d = disc_new(no_emit, NULL, 0, xport, svc, 1);
        CHECK(d && disc_add_sock(d, s, "snct0", 1) == 0);
        CHECK(plat_udp_connect4(x, LO, port) == 0 && plat_send(x, ans, sizeof ans) == (long)sizeof ans);
        disc_stats ds = { 0 };
        nl_n = nl_given = fa_n = 0;
        fake_if("snct0", t[i].ip, "255.0.0.0", IFF_UP | IFF_MULTICAST);
        if (t[i].ip2) fake_if("snct1", t[i].ip2, "255.0.0.0", IFF_UP | IFF_MULTICAST);
        if (t[i].record) nl_rec_add("snct0", t[i].ip, t[i].ip, 8);
        if (t[i].record2) nl_rec_add("snct1", t[i].ip2, t[i].ip2, 8);
        if (nl_n) nl_rec[0].link = t[i].record + t[i].record2 == HERE ? lo : lo + 1000;
        arm_list();
        nl_armed = 1;
        index_errno = EPERM;
        for (uint64_t now = plat_mono_ms(), end = now + 200; now < end && !ds.max_pump_records;
             now = plat_mono_ms()) {
            disc_pump(d, now);
            disc_get_stats(d, &ds);
            sleep_ms(5);
        }
        index_errno = 0;
        nl_armed = 0;
        disarm_list();
        disc_free(d);
        plat_sock_close(x);
        if ((ds.max_pump_records > 0) != t[i].taken) fprintf(stderr, "row %zu\n", i);
        CHECK((ds.max_pump_records > 0) == t[i].taken);
    }
    return 0;
}

/* What is wrong with the kernel's answer: some of it leaves no list, some is passed over. */
static int seam_ifaddrs_answer_faults(void)
{
    static const struct {
        int fault, list, peer, dumps;
    } t[] = {
        { NL_OK, 1, 1, 1 },         { NL_FOREIGN, 1, 1, 1 },  { NL_EINTR, 1, 1, 1 },
        { NL_DONE_ERROR, 0, 0, 3 }, { NL_INTR, 0, 0, 3 },     { NL_INTR_ONCE, 1, 1, 2 },
        { NL_LONG, 0, 0, 3 },       { NL_SHORT, 0, 0, 3 },    { NL_FAMILY, 1, 0, 1 },
        { NL_PEER_LEN, 1, 0, 1 },   { NL_LOCAL_LEN, 1, 0, 1 },
    };
    size_t n;
    nl_end = NLMSG_DONE;
    nl_parts = 1;
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        both("snct0", "10.1.0.2", "10.99.0.1", 24, "255.255.255.0", "10.1.0.255");
        nl_fault = t[i].fault;
        plat_ifaddr *a = both_read(&n);
        nl_fault = NL_OK;
        if ((a != NULL) != t[i].list || nl_dumps != t[i].dumps)
            fprintf(stderr, "fault %d: list %d, dumps %d\n", t[i].fault, a != NULL, nl_dumps);
        CHECK((a != NULL) == t[i].list && nl_dumps == t[i].dumps);
        if (a) {
            CHECK(n == 1 && on(a, n, "snct0", "10.99.0.9") == t[i].peer);
            CHECK(on(a, n, "snct0", "10.1.0.9") == !t[i].peer); /* else its own prefix */
        }
        free(a);
    }
    return 0;
}

/* With one descriptor free the list is whole; with none there is no list. */
static int seam_ifaddrs_few_descriptors(void)
{
    struct rlimit old, low;
    size_t n, n1, n0;
    plat_ifaddr *a = plat_ifaddrs(&n), *a1, *a0;
    CHECK(a);
    plat_sock top = plat_udp_open();
    CHECK(top != PLAT_BAD_SOCK && getrlimit(RLIMIT_NOFILE, &old) == 0);
    low = old;
    low.rlim_cur = (rlim_t)top + 1; /* top is the lowest free number, so this frees one */
    plat_sock_close(top);
    CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0);
    a1 = plat_ifaddrs(&n1);
    top = plat_udp_open();
    a0 = plat_ifaddrs(&n0);
    plat_sock_close(top);
    CHECK(setrlimit(RLIMIT_NOFILE, &old) == 0);
    CHECK(a1 && n1 == n && memcmp(a, a1, n * sizeof *a) == 0);
    CHECK(top != PLAT_BAD_SOCK && !a0 && n0 == 0);
    free(a);
    free(a1);
    return 0;
}

/* No descriptor is free when the index is asked for: no list, whatever errno the C library leaves
 * (it can differ in later calls). A label that names no interface is ENODEV, and listed. */
static int seam_ifaddrs_index_no_descriptor(void)
{
    size_t n;
    nl_end = NLMSG_DONE;
    nl_parts = 1;
    for (int v = 0; v < 4; v++) {
        both(v < 2 ? "lo" : "snctvip", "10.1.0.2", NULL, 24, "255.255.255.0", NULL);
        index_no_fd = v != 1 && v != 3;
        index_err = 0;
        plat_ifaddr *a = both_read(&n);
        if (index_no_fd) fprintf(stderr, "no descriptor: errno %d\n", index_err);
        CHECK(!index_no_fd || index_err != 0);
        CHECK((a != NULL) == !index_no_fd && n == (a ? 1u : 0u));
        if (a) CHECK((a[0].index != 0) == (v == 1));
        index_no_fd = 0;
        free(a);
    }
    errno = 0;
    CHECK(__real_if_nametoindex("snctvip") == 0 && errno == ENODEV);
    return 0;
}

/* A system that cannot report the arrival interface gives no discovery socket, and the one
 * that was opened is closed. */
static int seam_mdns_open_needs_pktinfo(void)
{
    plat_sock before = plat_udp_open();
    CHECK(before != PLAT_BAD_SOCK);
    plat_sock_close(before);
    pktinfo_fails = 1;
    plat_sock s = plat_mdns_open(LO);
    pktinfo_fails = 0;
    CHECK(s == PLAT_BAD_SOCK);
    plat_sock after = plat_udp_open();
    CHECK(after == before);
    plat_sock_close(after);
    s = plat_mdns_open(LO);
    CHECK(s != PLAT_BAD_SOCK);
    plat_sock_close(s);
    return 0;
}

/* The mDNS sockets are not inherited by a child process. */
static int seam_mdns_sockets_cloexec(void)
{
    disarm_list();
    fake_if("snct0", "127.0.0.1", "255.0.0.0", IFF_UP | IFF_MULTICAST);
    fake_if("snct1", "127.0.0.2", "255.0.0.0", IFF_UP | IFF_MULTICAST);
    arm_list();
    static const char *const svc[] = { "_sled_s1._udp" };
    snc_disc *d = disc_new(no_emit, NULL, 0, 5353, svc, 1);
    CHECK(d);
    int opened = disc_open_ifaces(d);
    disarm_list();
    int ok = opened == 2 && disc_nsocks(d) == 2;
    for (size_t i = 0; ok && i < 2; i++) {
        int fl = fcntl((int)disc_sock(d, i), F_GETFD);
        ok = fl >= 0 && (fl & FD_CLOEXEC);
    }
    disc_free(d);
    CHECK(ok);
    return 0;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "seam_close_waits_for_push", seam_close_waits_for_push },
        { "seam_wipes_psk_copy", seam_wipes_psk_copy },
        { "seam_wipes_device", seam_wipes_device },
        { "seam_poll_eintr_keeps_data", seam_poll_eintr_keeps_data },
        { "seam_push_wakes_loop", seam_push_wakes_loop },
        { "seam_browse_ends_with_context", seam_browse_ends_with_context },
        { "seam_prefixes_skip_bad_mask", seam_prefixes_skip_bad_mask },
        { "seam_prefixes_skip_down", seam_prefixes_skip_down },
        { "seam_ifaddrs_bad_mask", seam_ifaddrs_bad_mask },
        { "seam_ifaddrs_peer", seam_ifaddrs_peer },
        { "seam_ifaddrs_no_record", seam_ifaddrs_no_record },
        { "seam_ifaddrs_unreadable", seam_ifaddrs_unreadable },
        { "seam_ifaddrs_link", seam_ifaddrs_link },
        { "seam_disc_index_denied", seam_disc_index_denied },
        { "seam_ifaddrs_answer_faults", seam_ifaddrs_answer_faults },
        { "seam_ifaddrs_few_descriptors", seam_ifaddrs_few_descriptors },
        { "seam_ifaddrs_index_no_descriptor", seam_ifaddrs_index_no_descriptor },
        { "seam_mdns_open_needs_pktinfo", seam_mdns_open_needs_pktinfo },
        { "seam_mdns_sockets_cloexec", seam_mdns_sockets_cloexec },
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
