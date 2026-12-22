/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "plat.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#endif

/* ---- Networking ------------------------------------------------------- */

long plat_recv(plat_sock s, void *buf, size_t cap) { return plat_recv_from(s, buf, cap, NULL); }

int plat_net_init(void) { return 0; }
void plat_net_cleanup(void) {}

plat_sock plat_udp_open(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return PLAT_BAD_SOCK;
#ifdef __linux__
    int v = IP_PMTUDISC_PROBE;
    (void)setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &v, sizeof v);
#endif
    /* Other POSIX systems (macOS) have no equivalent knob: none. */
    return fd;
}

void plat_sock_close(plat_sock s)
{
    if (s != PLAT_BAD_SOCK) close((int)s);
}

int plat_parse_ip(const char *s, uint8_t ip[4])
{
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, s, &a4) == 1) {
        memcpy(ip, &a4, 4);
        return 4;
    }
    return inet_pton(AF_INET6, s, &a6) == 1 ? 6 : -1;
}

static void fill4(struct sockaddr_in *sa, const uint8_t ip[4], uint16_t port)
{
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    memcpy(&sa->sin_addr, ip, 4);
    sa->sin_port = htons(port);
}

int plat_udp_bind4(plat_sock s, const uint8_t ip[4], uint16_t port)
{
    struct sockaddr_in sa;
    fill4(&sa, ip, port);
    return bind((int)s, (struct sockaddr *)&sa, sizeof sa) == 0 ? 0 : -1;
}

plat_sock plat_mdns_open(const uint8_t ip[4])
{
    plat_sock s = plat_udp_open();
    if (s == PLAT_BAD_SOCK) return PLAT_BAD_SOCK;
    static const uint8_t group[4] = { 224, 0, 0, 251 }, any[4] = { 0 };
    struct ip_mreq mq;
    memcpy(&mq.imr_multiaddr, group, 4);
    memcpy(&mq.imr_interface, ip, 4);
    unsigned char ttl = 1, loop = 1;
    int on = 1;
    (void)setsockopt((int)s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    (void)setsockopt((int)s, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    (void)setsockopt((int)s, IPPROTO_IP, IP_MULTICAST_IF, &mq.imr_interface, sizeof mq.imr_interface);
    if (setsockopt((int)s, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) != 0 ||
        setsockopt((int)s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mq, sizeof mq) != 0 ||
        plat_udp_bind4(s, any, 0) != 0) {
        plat_sock_close(s);
        return PLAT_BAD_SOCK;
    }
    return s;
}

plat_sock plat_mdns_member_open(const uint8_t ip[4])
{
    plat_sock s = plat_udp_open();
    if (s == PLAT_BAD_SOCK) return PLAT_BAD_SOCK;
    static const uint8_t group[4] = { 224, 0, 0, 251 };
    struct ip_mreq mq;
    memcpy(&mq.imr_multiaddr, group, 4);
    memcpy(&mq.imr_interface, ip, 4);
    unsigned char ttl = 1, loop = 1;
    int on = 1;
    (void)setsockopt((int)s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    (void)setsockopt((int)s, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    (void)setsockopt((int)s, IPPROTO_IP, IP_MULTICAST_IF, &mq.imr_interface, sizeof mq.imr_interface);
#ifdef __linux__
    int off = 0;
    if (setsockopt((int)s, IPPROTO_IP, IP_MULTICAST_ALL, &off, sizeof off) != 0) {
        plat_sock_close(s);
        return PLAT_BAD_SOCK;
    }
#endif
    if (setsockopt((int)s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) != 0 ||
        setsockopt((int)s, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) != 0 ||
        plat_udp_bind4(s, group, 5353) != 0 || /* the group's address: no unicast to 5353 */
        setsockopt((int)s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mq, sizeof mq) != 0) {
        plat_sock_close(s);
        return PLAT_BAD_SOCK;
    }
    return s;
}

int plat_udp_connect4(plat_sock s, const uint8_t ip[4], uint16_t port)
{
    struct sockaddr_in sa;
    fill4(&sa, ip, port);
    return connect((int)s, (struct sockaddr *)&sa, sizeof sa) == 0 ? 0 : -1;
}

int plat_udp_local4(plat_sock s, uint8_t ip[4], uint16_t *port)
{
    struct sockaddr_in sa;
    socklen_t l = sizeof sa;
    if (getsockname((int)s, (struct sockaddr *)&sa, &l) != 0 || sa.sin_family != AF_INET) return -1;
    memcpy(ip, &sa.sin_addr, 4);
    *port = ntohs(sa.sin_port);
    return 0;
}

int plat_send_errno_retry(int e)
{
    switch (e) {
    case ECONNREFUSED:
    case EHOSTUNREACH:
    case ENETUNREACH:
    case EHOSTDOWN:
    case ENOPROTOOPT:
    case EPROTO:
    case EMSGSIZE:
#ifdef ENONET
    case ENONET: /* Linux: ICMP destination unreachable, code 8 */
#endif
        return 1;
    default:
        return 0;
    }
}

long plat_send(plat_sock s, const void *buf, size_t len)
{
    int retried = 0;
    for (;;) {
        ssize_t n = send((int)s, buf, len, MSG_NOSIGNAL);
        if (n >= 0) return (long)n;
        if (errno == EINTR) continue;
        /* A pending ICMP error: this call reported and cleared it without sending.
         * Send once more, so an ICMP message (possibly forged) does not cost a datagram
         * (transport 9.4 item 4). */
        if (!retried && plat_send_errno_retry(errno)) {
            retried = 1;
            continue;
        }
        return -1; /* EAGAIN and every other error: nothing sent, no state change */
    }
}

int plat_recv_errno_fatal(int e)
{
    return e == EBADF || e == ENOTSOCK || e == EFAULT || e == EINVAL;
}

#ifdef SNC_TESTING
atomic_int plat_test_recv_errno;
atomic_intptr_t plat_test_recv_sock = PLAT_BAD_SOCK;
atomic_int plat_test_recv_injected;
#endif

long plat_recv_from(plat_sock s, void *buf, size_t cap, plat_from *from)
{
    int consumed = 0;
    if (from) memset(from, 0, sizeof *from);
    for (;;) {
        ssize_t n;
#ifdef SNC_TESTING
        int inj = atomic_load(&plat_test_recv_errno);
        plat_sock only = atomic_load(&plat_test_recv_sock);
        if (inj && (only == PLAT_BAD_SOCK || only == s)) {
            atomic_fetch_add(&plat_test_recv_injected, 1);
            n = -1;
            errno = inj;
        } else
#endif
        {
            struct sockaddr_in sa;
            struct iovec iov = { buf, cap };
            union { /* aligned for cmsghdr */
                struct cmsghdr h;
                char b[CMSG_SPACE(sizeof(struct in_pktinfo))];
            } ctl;
            struct msghdr mh;
            memset(&sa, 0, sizeof sa);
            memset(&mh, 0, sizeof mh);
            mh.msg_name = &sa;
            mh.msg_namelen = sizeof sa;
            mh.msg_iov = &iov;
            mh.msg_iovlen = 1;
            mh.msg_control = ctl.b;
            mh.msg_controllen = sizeof ctl.b;
            n = recvmsg((int)s, &mh, 0);
            if (n >= 0 && from) {
                memcpy(from->ip, &sa.sin_addr, 4);
                from->port = ntohs(sa.sin_port);
                for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
                    if (c->cmsg_level != IPPROTO_IP || c->cmsg_type != IP_PKTINFO) continue;
                    struct in_pktinfo pi;
                    memcpy(&pi, CMSG_DATA(c), sizeof pi);
                    from->ifindex = (unsigned)pi.ipi_ifindex;
                }
            }
        }
        if (n >= 0) return (long)n;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return PLAT_NONE;
        if (plat_recv_errno_fatal(errno)) return PLAT_ERR;
        /* Any other error (EINTR or an ICMP-derived one) is consumed by this call. A
         * persistent one would never end, so the retries are capped. */
        if (++consumed >= PLAT_RECV_RETRY_MAX) return PLAT_NONE;
    }
}

static void wait_ms(int ms)
{
    if (ms <= 0) return;
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

static int poll_core(struct pollfd *pf, const plat_sock *socks, int n, int timeout_ms,
                     int *readable)
{
    for (int i = 0; i < n; i++) {
        pf[i].fd = (int)socks[i];
        pf[i].events = POLLIN;
        pf[i].revents = 0;
    }
    /* A signal that interrupts poll must not start the wait again. One more ms, because
     * plat_mono_ms truncates: it must not end early either. */
    uint64_t end = plat_mono_ms() + (uint64_t)timeout_ms + 1;
    int r, left = timeout_ms;
    while ((r = poll(pf, (nfds_t)n, left)) < 0 && errno == EINTR) {
        if (timeout_ms <= 0) continue;
        uint64_t now = plat_mono_ms();
        uint64_t rest = now < end ? end - now : 0;
        if (rest < (uint64_t)left) left = (int)rest;
    }
    if (r < 0) {
        int e = errno;
        wait_ms(left); /* the caller polls again: a failure that lasts must not spin it */
        if (e == EFAULT) return -1;
        for (int i = 0; i < n; i++) readable[i] = 0;
        return 0;
    }
    int cnt = 0;
    for (int i = 0; i < n; i++) {
        /* POLLERR: a pending ICMP error. recv consumes it, so report it readable. POLLNVAL
         * and POLLHUP: the descriptor was closed, or its number is something else's now.
         * poll returns at once while it is polled, so it must be read: recv reports PLAT_ERR
         * if it is not a socket. If it is another socket, recv cannot tell. */
        readable[i] = (pf[i].revents & (POLLIN | POLLERR | POLLNVAL | POLLHUP)) != 0;
        cnt += readable[i];
    }
    return cnt;
}

int plat_poll(const plat_sock *socks, int n, int timeout_ms, int *readable)
{
    struct pollfd pf[16];
    if (n < 0 || n > 16) return -1;
    return poll_core(pf, socks, n, timeout_ms, readable);
}

int plat_pollbuf_reserve(plat_pollbuf *b, size_t n)
{
    if (n <= b->cap) return 0;
    void *p = realloc(b->p, n * sizeof(struct pollfd));
    if (!p) return -1;
    b->p = p;
    b->cap = n;
    return 0;
}

void plat_pollbuf_free(plat_pollbuf *b)
{
    free(b->p);
    b->p = NULL;
    b->cap = 0;
}

int plat_poll_buf(plat_pollbuf *b, const plat_sock *socks, int n, int timeout_ms, int *readable)
{
    if (n < 0 || (size_t)n > b->cap) return -1;
    return poll_core(b->p, socks, n, timeout_ms, readable);
}

int plat_wake_open(plat_wake *w)
{
    static const uint8_t lo[4] = { 127, 0, 0, 1 };
    uint8_t ip[4];
    uint16_t port;
    w->rx = plat_udp_open();
    w->tx = plat_udp_open();
    if (w->rx == PLAT_BAD_SOCK || w->tx == PLAT_BAD_SOCK ||
        plat_udp_bind4(w->rx, lo, 0) != 0 || plat_udp_local4(w->rx, ip, &port) != 0 ||
        plat_udp_connect4(w->tx, ip, port) != 0 ||
        /* Connect rx back to tx so the kernel drops every other local sender. */
        plat_udp_local4(w->tx, ip, &port) != 0 || plat_udp_connect4(w->rx, ip, port) != 0) {
        plat_wake_close(w);
        return -1;
    }
    return 0;
}

void plat_wake_close(plat_wake *w)
{
    plat_sock_close(w->rx);
    plat_sock_close(w->tx);
    w->rx = w->tx = PLAT_BAD_SOCK;
}

void plat_wake_send(plat_wake *w)
{
    static const uint8_t b = 1;
    (void)plat_send(w->tx, &b, 1);
}

void plat_wake_drain(plat_wake *w)
{
    uint8_t b[64];
    /* One wake is enough; bounded so a flood cannot hold the loop here. */
    for (int i = 0; i < 64; i++)
        if (plat_recv(w->rx, b, sizeof b) < 0) break;
}

/* The prefix length of a netmask, or -1 when it is missing or not ones then zeros. */
static int mask_bits(const struct sockaddr *nm)
{
    if (!nm || nm->sa_family != AF_INET) return -1;
    uint32_t mask = ntohl(((const struct sockaddr_in *)(const void *)nm)->sin_addr.s_addr);
    /* ~mask + 1 is then a power of two (or 0 for /0). */
    uint32_t inv = ~mask;
    if ((inv & (inv + 1u)) != 0) return -1;
    int bits = 0;
    for (uint32_t m = mask; m; m <<= 1) bits++;
    return bits;
}

sn_prefix *plat_local_prefixes(size_t *n)
{
    struct ifaddrs *ifa, *p;
    *n = 0;
    if (getifaddrs(&ifa) != 0) return NULL;
    size_t cap = 0;
    for (p = ifa; p; p = p->ifa_next) cap++;
    sn_prefix *out = calloc(cap ? cap : 1, sizeof *out);
    if (!out) {
        freeifaddrs(ifa);
        return NULL;
    }
    for (p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (!(p->ifa_flags & IFF_UP)) continue;
        int bits = mask_bits(p->ifa_netmask);
        if (bits < 0) continue;
        sn_prefix *e = &out[(*n)++];
        memset(e->a16, 0, 10);
        e->a16[10] = e->a16[11] = 0xff;
        memcpy(e->a16 + 12, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, 4);
        e->is_v4 = 1;
        e->bits = bits;
    }
    freeifaddrs(ifa);
    return out;
}

#ifdef __linux__
/* One IPv4 address as the kernel has it. getifaddrs has one place for the other end and the
 * broadcast address, and the broadcast address takes it. */
typedef struct {
    char     label[IF_NAMESIZE];
    uint8_t  ip[4], peer[4]; /* peer: ip when there is no other end */
    unsigned bits, link;
    int      used;
} nl_addr;

static void nl_addr_get(struct nlmsghdr *h, nl_addr *e)
{
    struct ifaddrmsg *m = NLMSG_DATA(h);
    int left = (int)IFA_PAYLOAD(h), has_peer = 0;
    memset(e, 0, sizeof *e);
    e->bits = m->ifa_prefixlen;
    e->link = m->ifa_index;
    for (struct rtattr *r = IFA_RTA(m); RTA_OK(r, left); r = RTA_NEXT(r, left)) {
        size_t l = RTA_PAYLOAD(r);
        if (r->rta_type == IFA_LOCAL && l == 4) {
            memcpy(e->ip, RTA_DATA(r), 4);
        } else if (r->rta_type == IFA_ADDRESS && l == 4) {
            memcpy(e->peer, RTA_DATA(r), 4);
            has_peer = 1;
        } else if (r->rta_type == IFA_LABEL) {
            memcpy(e->label, RTA_DATA(r), l < sizeof e->label ? l : sizeof e->label - 1);
        }
    }
    if (!has_peer) memcpy(e->peer, e->ip, 4);
}

/* Every IPv4 address (RTM_GETADDR). Returns a malloc'd array, with *n set to its length, or
 * NULL when it cannot all be read. */
static nl_addr *nl_addrs(size_t *n)
{
    struct {
        struct nlmsghdr  h;
        struct ifaddrmsg m;
    } q;
    union { /* a dump sends at most 8192 octets at a time to a reader with this much room */
        struct nlmsghdr h;
        char            b[8192];
    } buf;
    size_t cap = 0;
    nl_addr *a = NULL;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE), done = 0;
    *n = 0;
    if (fd < 0) return NULL;
    memset(&q, 0, sizeof q);
    q.h.nlmsg_len = sizeof q;
    q.h.nlmsg_type = RTM_GETADDR;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    q.h.nlmsg_seq = 1;
    q.m.ifa_family = AF_INET;
    if (send(fd, &q, sizeof q, 0) == (ssize_t)sizeof q)
        while (!done) {
            struct sockaddr_nl from;
            socklen_t fl = sizeof from;
            memset(&from, 0, sizeof from);
            ssize_t r = recvfrom(fd, buf.b, sizeof buf.b, MSG_TRUNC, (struct sockaddr *)&from, &fl);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0 || (size_t)r > sizeof buf.b) break; /* failed, or cut */
            if (from.nl_pid != 0) continue; /* not the kernel's */
            int bad = 0;
            struct nlmsghdr *h;
            for (size_t off = 0; !done && !bad && off + sizeof *h <= (size_t)r; off += NLMSG_ALIGN(h->nlmsg_len)) {
                h = (struct nlmsghdr *)(void *)(buf.b + off);
                if (h->nlmsg_len < sizeof *h || h->nlmsg_len > (size_t)r - off) {
                    bad = 1;
                    break;
                }
                if (h->nlmsg_seq != 1) continue;
                if (h->nlmsg_flags & NLM_F_DUMP_INTR) bad = 1; /* changed meanwhile: not one list */
                if (h->nlmsg_type == NLMSG_ERROR) bad = 1;
                if (h->nlmsg_type == NLMSG_DONE) {
                    int err = 0;
                    if (h->nlmsg_len >= NLMSG_LENGTH(sizeof err)) memcpy(&err, NLMSG_DATA(h), sizeof err);
                    if (err < 0) bad = 1;
                    done = !bad;
                }
                if (bad || h->nlmsg_type != RTM_NEWADDR) continue;
                if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg)) ||
                    ((struct ifaddrmsg *)NLMSG_DATA(h))->ifa_family != AF_INET)
                    continue;
                if (*n == cap) {
                    cap = cap ? 2 * cap : 16;
                    nl_addr *p = realloc(a, cap * sizeof *a);
                    if (!p) {
                        bad = 1;
                        break;
                    }
                    a = p;
                }
                nl_addr_get(h, &a[(*n)++]);
            }
            if (bad) break;
        }
    close(fd);
    if (done && !a) a = calloc(1, sizeof *a); /* no address is not a failure */
    if (!done) {
        free(a);
        a = NULL;
    }
    return a;
}
#endif

plat_ifaddr *plat_ifaddrs(size_t *n)
{
    struct ifaddrs *ifa, *p;
    *n = 0;
    if (getifaddrs(&ifa) != 0) return NULL;
    size_t cap = 0;
    for (p = ifa; p; p = p->ifa_next) cap++;
    plat_ifaddr *a = calloc(cap ? cap : 1, sizeof *a);
    if (!a) {
        freeifaddrs(ifa);
        return NULL;
    }
#ifdef __linux__
    size_t nl_n, nl_at = 0;
    nl_addr *nl = NULL;
    for (int t = 0; t < 3 && !nl; t++) nl = nl_addrs(&nl_n); /* an interrupted dump is asked for again */
    if (!nl) goto fail;
#endif
    for (p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        plat_ifaddr *e = &a[(*n)++];
        strncpy(e->name, p->ifa_name, sizeof e->name - 1);
        errno = 0;
        e->index = if_nametoindex(p->ifa_name);
        /* 0 for a label that names no interface, or where the index cannot be asked for: told by
         * name. Out of descriptors (ENOENT too, from glibc) or memory, it is the list that cannot be
         * read for now. */
        if (e->index == 0 && (errno == EMFILE || errno == ENFILE || errno == ENOENT || errno == ENOMEM ||
                              errno == ENOBUFS))
            goto fail;
        e->link = e->index;
        e->flags = ((p->ifa_flags & IFF_UP) ? PLAT_IF_UP : 0) |
                   ((p->ifa_flags & IFF_MULTICAST) ? PLAT_IF_MULTICAST : 0) |
                   ((p->ifa_flags & IFF_LOOPBACK) ? PLAT_IF_LOOPBACK : 0) |
                   ((p->ifa_flags & IFF_POINTOPOINT) ? PLAT_IF_P2P : 0);
        memcpy(e->ip, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, 4);
        memcpy(e->peer, e->ip, 4);
        int bits = mask_bits(p->ifa_netmask);
        e->bits = bits < 0 ? 32 : (unsigned)bits;
#ifdef __linux__
        /* Its record, taken once: entries alike but for their peers get one each. Both lists
         * come in the same order, so it is next. None (the address came in between): no peer,
         * and the index of its label. */
        for (size_t k = 0; k < nl_n; k++) {
            nl_addr *r = &nl[(nl_at + k) % nl_n];
            if (r->used || r->bits != e->bits || memcmp(r->ip, e->ip, 4) != 0 ||
                strcmp(r->label, p->ifa_name) != 0)
                continue;
            r->used = 1;
            nl_at += k + 1;
            memcpy(e->peer, r->peer, 4);
            e->link = r->link;
            break;
        }
#else
        if ((p->ifa_flags & IFF_POINTOPOINT) && p->ifa_dstaddr && p->ifa_dstaddr->sa_family == AF_INET)
            memcpy(e->peer, &((struct sockaddr_in *)p->ifa_dstaddr)->sin_addr, 4);
#endif
    }
#ifdef __linux__
    free(nl);
#endif
    freeifaddrs(ifa);
    return a;
fail:
#ifdef __linux__
    free(nl);
#endif
    freeifaddrs(ifa);
    free(a);
    *n = 0;
    return NULL;
}

/* ---- Clocks ----------------------------------------------------------- */

uint64_t plat_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

int64_t plat_real_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

/* ---- Threads ---------------------------------------------------------- */

struct plat_thread {
    pthread_t th;
    void (*fn)(void *);
    void *arg;
};
struct plat_mutex {
    pthread_mutex_t m;
};
struct plat_cond {
    pthread_cond_t c;
};

static void *thread_main(void *p)
{
    struct plat_thread *t = p;
    t->fn(t->arg);
    return NULL;
}

plat_thread *plat_thread_start(void (*fn)(void *), void *arg)
{
    struct plat_thread *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    t->fn = fn;
    t->arg = arg;
    if (pthread_create(&t->th, NULL, thread_main, t) != 0) {
        free(t);
        return NULL;
    }
    return t;
}

void plat_thread_join(plat_thread *t)
{
    pthread_join(t->th, NULL);
    free(t);
}

void plat_thread_detach(plat_thread *t)
{
    pthread_detach(t->th);
    free(t);
}

plat_tid plat_thread_self(void) { return (plat_tid)(uintptr_t)pthread_self(); }

plat_mutex *plat_mutex_new(void)
{
    struct plat_mutex *m = calloc(1, sizeof *m);
    if (m && pthread_mutex_init(&m->m, NULL) != 0) {
        free(m);
        return NULL;
    }
    return m;
}

void plat_mutex_free(plat_mutex *m)
{
    if (!m) return;
    pthread_mutex_destroy(&m->m);
    free(m);
}

void plat_mutex_lock(plat_mutex *m) { pthread_mutex_lock(&m->m); }
void plat_mutex_unlock(plat_mutex *m) { pthread_mutex_unlock(&m->m); }

plat_cond *plat_cond_new(void)
{
    struct plat_cond *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    int r = pthread_cond_init(&c->c, &a);
    pthread_condattr_destroy(&a);
    if (r != 0) {
        free(c);
        return NULL;
    }
    return c;
}

void plat_cond_free(plat_cond *c)
{
    if (!c) return;
    pthread_cond_destroy(&c->c);
    free(c);
}

void plat_cond_signal(plat_cond *c) { pthread_cond_signal(&c->c); }
void plat_cond_broadcast(plat_cond *c) { pthread_cond_broadcast(&c->c); }

int plat_cond_timedwait(plat_cond *c, plat_mutex *m, uint64_t timeout_ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ns = (uint64_t)ts.tv_nsec + (timeout_ms % 1000u) * 1000000u;
    ts.tv_sec += (time_t)(timeout_ms / 1000u + ns / 1000000000u);
    ts.tv_nsec = (long)(ns % 1000000000u);
    return pthread_cond_timedwait(&c->c, &m->m, &ts) == ETIMEDOUT ? 1 : 0;
}
