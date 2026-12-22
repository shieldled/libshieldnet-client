/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * The Win32 platform layer (Winsock 2, IP Helper, Win32 threads), the counterpart of
 * plat_posix.c. Socket errors are mapped to the errno values plat_posix.c sees, so the
 * receive policy (plat_recv_errno_fatal) and its test seam are the same on both.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <mswsock.h>
#include <process.h>
#include <windows.h>
#include <timeapi.h>

#include "plat.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#ifndef SIO_UDP_NETRESET
#define SIO_UDP_NETRESET _WSAIOW(IOC_VENDOR, 15)
#endif

/* ---- Networking ------------------------------------------------------- */

long plat_recv(plat_sock s, void *buf, size_t cap) { return plat_recv_from(s, buf, cap, NULL); }

int plat_net_init(void)
{
    WSADATA wd;
    /* Winsock counts WSAStartup calls itself; each one is matched by one WSACleanup. */
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return -1;
    /* 1 ms timer resolution while a context exists, as on Linux: at the default 15.6 ms
     * tick, the I/O loop's short WSAPoll timeouts and its callers' sleeps round up to the
     * next tick, which at 60 fps delivers frames in bursts. Since Windows 10 2004 it
     * applies to this process only. Counted like WSAStartup: each call is matched by one
     * timeEndPeriod. */
    (void)timeBeginPeriod(1);
    return 0;
}

void plat_net_cleanup(void)
{
    (void)timeEndPeriod(1);
    (void)WSACleanup();
}

plat_sock plat_udp_open(void)
{
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) return PLAT_BAD_SOCK;
    u_long nb = 1;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) {
        closesocket(s);
        return PLAT_BAD_SOCK;
    }
    /* §7.6: an ICMP error must not reach the socket. Windows would report a port
     * unreachable as WSAECONNRESET and a TTL expiry as WSAENETRESET on the next recv. */
    BOOL off = FALSE;
    DWORD got;
    (void)WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof off, NULL, 0, &got, NULL, NULL);
    (void)WSAIoctl(s, SIO_UDP_NETRESET, &off, sizeof off, NULL, 0, &got, NULL, NULL);
    return (plat_sock)s;
}

void plat_sock_close(plat_sock s)
{
    if (s != PLAT_BAD_SOCK) closesocket((SOCKET)s);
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
    return bind((SOCKET)s, (struct sockaddr *)&sa, sizeof sa) == 0 ? 0 : -1;
}

plat_sock plat_mdns_open(const uint8_t ip[4])
{
    plat_sock s = plat_udp_open();
    if (s == PLAT_BAD_SOCK) return PLAT_BAD_SOCK;
    static const uint8_t group[4] = { 224, 0, 0, 251 };
    struct ip_mreq mq;
    memcpy(&mq.imr_multiaddr, group, 4);
    memcpy(&mq.imr_interface, ip, 4);
    DWORD ttl = 1, loop = 1;
    BOOL excl = TRUE;
    (void)setsockopt((SOCKET)s, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&ttl, sizeof ttl);
    (void)setsockopt((SOCKET)s, IPPROTO_IP, IP_MULTICAST_LOOP, (const char *)&loop, sizeof loop);
    (void)setsockopt((SOCKET)s, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&mq.imr_interface,
                     sizeof mq.imr_interface);
    if (setsockopt((SOCKET)s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof excl) != 0 ||
        setsockopt((SOCKET)s, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mq, sizeof mq) != 0 ||
        plat_udp_bind4(s, ip, 0) != 0) {
        plat_sock_close(s);
        return PLAT_BAD_SOCK;
    }
    return s;
}

/* None on Windows: it cannot bind the group's address, and on 0.0.0.0:5353, shared, which socket
 * gets a unicast datagram is undefined, so a browse could take unicast meant for Bonjour or the
 * system's mDNS. The browse asks from its own port alone, as before (plat.h). */
plat_sock plat_mdns_member_open(const uint8_t ip[4])
{
    (void)ip;
    return PLAT_BAD_SOCK;
}

int plat_udp_connect4(plat_sock s, const uint8_t ip[4], uint16_t port)
{
    struct sockaddr_in sa;
    fill4(&sa, ip, port);
    return connect((SOCKET)s, (struct sockaddr *)&sa, sizeof sa) == 0 ? 0 : -1;
}

int plat_udp_local4(plat_sock s, uint8_t ip[4], uint16_t *port)
{
    struct sockaddr_in sa;
    int l = sizeof sa;
    if (getsockname((SOCKET)s, (struct sockaddr *)&sa, &l) != 0 || sa.sin_family != AF_INET) return -1;
    memcpy(ip, &sa.sin_addr, 4);
    *port = ntohs(sa.sin_port);
    return 0;
}

/* A Winsock error as the errno plat_posix.c would see for it. */
static int wsa_errno(int e)
{
    switch (e) {
    case WSAEWOULDBLOCK: return EWOULDBLOCK;
    case WSAEINTR: return EINTR;
    case WSAEBADF: return EBADF;
    case WSAENOTSOCK: return ENOTSOCK;
    case WSAEOPNOTSUPP: return ENOTSOCK; /* Wine's answer for a handle that is not a socket */
    case WSANOTINITIALISED: return EBADF; /* no Winsock: no usable socket either */
    case WSAEFAULT: return EFAULT;
    case WSAEINVAL: return EINVAL;
    case WSAECONNRESET: return ECONNREFUSED; /* ICMP port unreachable */
    case WSAENETRESET: return ENETRESET;
    case WSAEMSGSIZE: return EMSGSIZE;
    case WSAEHOSTUNREACH: return EHOSTUNREACH;
    case WSAENETUNREACH: return ENETUNREACH;
    case WSAENOBUFS: return ENOBUFS;
    case WSAETIMEDOUT: return ETIMEDOUT;
    default: return e; /* WSA codes are above every errno value: never fatal */
    }
}

int plat_send_errno_retry(int e)
{
    return e == WSAECONNRESET || e == WSAENETRESET || e == WSAEHOSTUNREACH ||
           e == WSAENETUNREACH || e == WSAEHOSTDOWN || e == WSAEMSGSIZE;
}

long plat_send(plat_sock s, const void *buf, size_t len)
{
    int retried = 0;
    if (len > INT_MAX) return -1;
    for (;;) {
        int n = send((SOCKET)s, buf, (int)len, 0);
        if (n != SOCKET_ERROR) return (long)n;
        int e = WSAGetLastError();
        if (e == WSAEINTR) continue;
        /* A pending ICMP error: this call reported and cleared it without sending.
         * Send once more, so an ICMP message (possibly forged) does not cost a datagram
         * (transport 9.4 item 4). */
        if (!retried && plat_send_errno_retry(e)) {
            retried = 1;
            continue;
        }
        return -1; /* WSAEWOULDBLOCK and every other error: nothing sent, no state change */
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
    if (cap > INT_MAX) cap = INT_MAX;
    for (;;) {
        int n, e = 0;
#ifdef SNC_TESTING
        int inj = atomic_load(&plat_test_recv_errno);
        plat_sock only = atomic_load(&plat_test_recv_sock);
        if (inj && (only == PLAT_BAD_SOCK || only == s)) {
            atomic_fetch_add(&plat_test_recv_injected, 1);
            n = -1;
            e = inj;
        } else
#endif
        {
            struct sockaddr_in sa;
            int fl = sizeof sa;
            memset(&sa, 0, sizeof sa);
            n = recvfrom((SOCKET)s, buf, (int)cap, 0, (struct sockaddr *)&sa, &fl);
            if (n != SOCKET_ERROR) {
                if (from) {
                    memcpy(from->ip, &sa.sin_addr, 4);
                    from->port = ntohs(sa.sin_port);
                }
            } else {
                n = -1;
                e = wsa_errno(WSAGetLastError());
            }
        }
        if (n >= 0) return (long)n;
        if (e == EAGAIN || e == EWOULDBLOCK) return PLAT_NONE;
        if (plat_recv_errno_fatal(e)) return PLAT_ERR;
        /* Any other error (an ICMP-derived one, or WSAEMSGSIZE: a datagram longer than
         * cap, dropped) is consumed by this call. A persistent one would never end, so
         * the retries are capped. */
        if (++consumed >= PLAT_RECV_RETRY_MAX) return PLAT_NONE;
    }
}

/* Whether s is not a usable socket any more: not a socket, or there is no Winsock
 * (wsa_errno). Reads nothing from it. */
static int sock_invalid(plat_sock s)
{
    int type, l = sizeof type;
    if (getsockopt((SOCKET)s, SOL_SOCKET, SO_TYPE, (char *)&type, &l) == 0) return 0;
    int e = wsa_errno(WSAGetLastError());
    return e == ENOTSOCK || e == EBADF;
}

static int poll_core(WSAPOLLFD *pf, const plat_sock *socks, int n, int timeout_ms, int *readable)
{
    for (int i = 0; i < n; i++) {
        pf[i].fd = (SOCKET)socks[i];
        pf[i].events = POLLRDNORM;
        pf[i].revents = 0;
    }
    int r;
    if (n == 0) {
        /* WSAPoll refuses an empty set. */
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
        return 0;
    }
    do {
        r = WSAPoll(pf, (ULONG)n, timeout_ms);
    } while (r == SOCKET_ERROR && WSAGetLastError() == WSAEINTR);
    int cnt = 0;
    if (r == SOCKET_ERROR) {
        int e = wsa_errno(WSAGetLastError());
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms); /* as plat_posix.c: a failure that lasts must not spin */
        if (e == EFAULT) return -1;
        /* With no valid socket in the set WSAPoll fails (WSAEINVAL, WSAENOTSOCK under Wine)
         * instead of reporting POLLNVAL, and WSAEINVAL alone does not say so: ask each. */
        for (int i = 0; i < n; i++) {
            readable[i] = sock_invalid(socks[i]);
            cnt += readable[i];
        }
        return cnt;
    }
    for (int i = 0; i < n; i++) {
        /* POLLERR: a pending socket error. recv consumes it, so report it readable.
         * POLLNVAL and POLLHUP: as plat_posix.c. */
        readable[i] = (pf[i].revents & (POLLRDNORM | POLLERR | POLLNVAL | POLLHUP)) != 0;
        cnt += readable[i];
    }
    return cnt;
}

int plat_poll(const plat_sock *socks, int n, int timeout_ms, int *readable)
{
    WSAPOLLFD pf[16];
    if (n < 0 || n > 16) return -1;
    return poll_core(pf, socks, n, timeout_ms, readable);
}

int plat_pollbuf_reserve(plat_pollbuf *b, size_t n)
{
    if (n <= b->cap) return 0;
    void *p = realloc(b->p, n * sizeof(WSAPOLLFD));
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
        /* Connect rx back to tx so the stack drops every other local sender. */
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

/* The IPv4 adapter list, or NULL. Free with free(). */
static IP_ADAPTER_ADDRESSES *adapters(void)
{
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG len = 16384;
    for (int tries = 0; tries < 4; tries++) {
        IP_ADAPTER_ADDRESSES *a = malloc(len);
        if (!a) return NULL;
        ULONG r = GetAdaptersAddresses(AF_INET, flags, NULL, a, &len);
        if (r == NO_ERROR) return a;
        free(a);
        if (r != ERROR_BUFFER_OVERFLOW) return NULL;
    }
    return NULL;
}

static size_t count_v4(const IP_ADAPTER_ADDRESSES *list)
{
    size_t n = 0;
    for (const IP_ADAPTER_ADDRESSES *p = list; p; p = p->Next)
        for (const IP_ADAPTER_UNICAST_ADDRESS *u = p->FirstUnicastAddress; u; u = u->Next)
            if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) n++;
    return n;
}

sn_prefix *plat_local_prefixes(size_t *n)
{
    *n = 0;
    IP_ADAPTER_ADDRESSES *list = adapters();
    if (!list) return NULL;
    size_t cap = count_v4(list);
    sn_prefix *out = calloc(cap ? cap : 1, sizeof *out);
    if (!out) {
        free(list);
        return NULL;
    }
    for (const IP_ADAPTER_ADDRESSES *p = list; p; p = p->Next) {
        if (p->OperStatus != IfOperStatusUp) continue;
        for (const IP_ADAPTER_UNICAST_ADDRESS *u = p->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            if (u->OnLinkPrefixLength > 32) continue;
            sn_prefix *e = &out[(*n)++];
            memset(e->a16, 0, 10);
            e->a16[10] = e->a16[11] = 0xff;
            memcpy(e->a16 + 12, &((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr, 4);
            e->is_v4 = 1;
            e->bits = u->OnLinkPrefixLength;
        }
    }
    free(list);
    return out;
}

plat_ifaddr *plat_ifaddrs(size_t *n)
{
    *n = 0;
    IP_ADAPTER_ADDRESSES *list = adapters();
    if (!list) return NULL;
    size_t cap = count_v4(list);
    plat_ifaddr *a = calloc(cap ? cap : 1, sizeof *a);
    if (!a) {
        free(list);
        return NULL;
    }
    for (const IP_ADAPTER_ADDRESSES *p = list; p; p = p->Next) {
        char name[64];
        /* The name people see ("Ethernet"), else the adapter's GUID name. */
        if (!p->FriendlyName ||
            WideCharToMultiByte(CP_UTF8, 0, p->FriendlyName, -1, name, sizeof name, NULL, NULL) <= 1)
            snprintf(name, sizeof name, "%s", p->AdapterName ? p->AdapterName : "");
        unsigned flags = (p->OperStatus == IfOperStatusUp ? PLAT_IF_UP : 0) |
                         ((p->Flags & IP_ADAPTER_NO_MULTICAST) ? 0 : PLAT_IF_MULTICAST) |
                         (p->IfType == IF_TYPE_SOFTWARE_LOOPBACK ? PLAT_IF_LOOPBACK : 0) |
                         (p->IfType == IF_TYPE_PPP || p->IfType == IF_TYPE_TUNNEL ? PLAT_IF_P2P : 0);
        for (const IP_ADAPTER_UNICAST_ADDRESS *u = p->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            plat_ifaddr *e = &a[(*n)++];
            memcpy(e->name, name, sizeof e->name);
            e->index = e->link = p->IfIndex;
            e->flags = flags;
            memcpy(e->ip, &((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr, 4);
            memcpy(e->peer, e->ip, 4);
            e->bits = u->OnLinkPrefixLength > 32 ? 32 : u->OnLinkPrefixLength;
        }
    }
    free(list);
    return a;
}

/* ---- Clocks ----------------------------------------------------------- */

uint64_t plat_mono_ms(void)
{
    LARGE_INTEGER freq, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    uint64_t f = (uint64_t)freq.QuadPart;
    uint64_t c = (uint64_t)now.QuadPart;
    return (c / f) * 1000u + (c % f) * 1000u / f;
}

int64_t plat_real_ns(void)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    /* 100 ns ticks since 1601-01-01; 116444736000000000 of them before 1970-01-01. */
    return ((int64_t)t - 116444736000000000LL) * 100;
}

/* ---- Threads ---------------------------------------------------------- */

struct plat_thread {
    HANDLE h;
    void (*fn)(void *);
    void *arg;
};
struct plat_mutex {
    SRWLOCK l;
};
struct plat_cond {
    CONDITION_VARIABLE c;
};

static unsigned __stdcall thread_main(void *p)
{
    struct plat_thread *t = p;
    void (*fn)(void *) = t->fn;
    void *arg = t->arg;
    fn(arg);
    return 0;
}

plat_thread *plat_thread_start(void (*fn)(void *), void *arg)
{
    struct plat_thread *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    t->fn = fn;
    t->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 0, thread_main, t, 0, NULL);
    if (!h) {
        free(t);
        return NULL;
    }
    t->h = (HANDLE)h;
    return t;
}

void plat_thread_join(plat_thread *t)
{
    WaitForSingleObject(t->h, INFINITE);
    CloseHandle(t->h);
    free(t);
}

void plat_thread_detach(plat_thread *t)
{
    CloseHandle(t->h);
    free(t);
}

plat_tid plat_thread_self(void) { return (plat_tid)GetCurrentThreadId(); }

plat_mutex *plat_mutex_new(void)
{
    struct plat_mutex *m = calloc(1, sizeof *m);
    if (m) InitializeSRWLock(&m->l);
    return m;
}

void plat_mutex_free(plat_mutex *m) { free(m); }

void plat_mutex_lock(plat_mutex *m) { AcquireSRWLockExclusive(&m->l); }
void plat_mutex_unlock(plat_mutex *m) { ReleaseSRWLockExclusive(&m->l); }

plat_cond *plat_cond_new(void)
{
    struct plat_cond *c = calloc(1, sizeof *c);
    if (c) InitializeConditionVariable(&c->c);
    return c;
}

void plat_cond_free(plat_cond *c) { free(c); }

void plat_cond_signal(plat_cond *c) { WakeConditionVariable(&c->c); }
void plat_cond_broadcast(plat_cond *c) { WakeAllConditionVariable(&c->c); }

int plat_cond_timedwait(plat_cond *c, plat_mutex *m, uint64_t timeout_ms)
{
    /* INFINITE is 0xFFFFFFFF: a longer wait is cut to just under it (about 49 days), and
     * the caller's loop waits again. */
    DWORD ms = timeout_ms >= INFINITE ? INFINITE - 1 : (DWORD)timeout_ms;
    if (SleepConditionVariableSRW(&c->c, &m->l, ms, 0)) return 0;
    return GetLastError() == ERROR_TIMEOUT ? 1 : 0;
}
