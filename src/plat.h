/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * Platform layer: sockets, clocks, threads and local-interface enumeration.
 *
 * Nothing here exposes an OS type. Sockets are an integer handle, and the mutex,
 * condvar and thread are opaque heap objects, so plat_posix.c and plat_win32.c sit
 * behind the same header. Internal to the library.
 */
#ifndef SNC_PLAT_H
#define SNC_PLAT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifdef SNC_TESTING
#include <stdatomic.h>
#endif

#include "shieldnet/sn_source.h"

/* ---- Networking ------------------------------------------------------- */

typedef intptr_t plat_sock;
#define PLAT_BAD_SOCK ((plat_sock)-1)

/* Reference-counted OS networking start-up (Winsock). A no-op on POSIX. Pair every
 * successful init with one cleanup. Returns 0 on success. */
int plat_net_init(void);
void plat_net_cleanup(void);

/* A non-blocking AF_INET UDP socket with ICMP errors made harmless (§7.6: ICMP MUST be
 * ignored). Linux: IP_MTU_DISCOVER = IP_PMTUDISC_PROBE, as goshieldnet/v1/pmtu_linux.go.
 * Windows: SIO_UDP_CONNRESET and SIO_UDP_NETRESET off. macOS: none. */
plat_sock plat_udp_open(void);
void plat_sock_close(plat_sock s);

/* A plat_udp_open socket for mDNS queries on the interface with address ip: an ephemeral
 * port, multicast with TTL 1 and looped back, 224.0.0.251 joined. It allows no other socket
 * on its port (no SO_REUSEADDR or SO_REUSEPORT; SO_EXCLUSIVEADDRUSE on Windows), since the
 * answers come back to that port. On POSIX it reports the interface a datagram arrived on
 * (IP_PKTINFO). An option that cannot be set (exclusive use, IP_PKTINFO, the membership)
 * leaves no socket: PLAT_BAD_SOCK, and the browse goes on without that interface. */
plat_sock plat_mdns_open(const uint8_t ip[4]);

/* A plat_udp_open socket on UDP port 5353, which it shares with other mDNS sockets on this host
 * (SO_REUSEADDR; never SO_REUSEPORT, nor exclusive use), joined to 224.0.0.251 on the interface
 * with address ip and multicast from it with TTL 1, looped back. A query sent from it asks for
 * a multicast answer (no QU bit), which reaches the host where a firewall drops unicast answers
 * to a plat_mdns_open socket's port. It is bound to 224.0.0.251, as browsers bind theirs: on
 * 0.0.0.0, the last socket bound on a shared port takes all its unicast (Linux), and Avahi
 * would get none of it while the browse runs. On Linux it takes the group's datagrams only
 * from that interface (IP_MULTICAST_ALL off); it reports the interface a datagram arrived on
 * (IP_PKTINFO). IP_MULTICAST_ALL (Linux), SO_REUSEADDR, IP_PKTINFO, the bind or the membership
 * failing, or port 5353 held exclusively by another socket, leaves no socket: PLAT_BAD_SOCK, and the browse goes on with the plat_mdns_open socket alone.
 * POSIX only: on Windows it is always PLAT_BAD_SOCK (plat_win32.c). */
plat_sock plat_mdns_member_open(const uint8_t ip[4]);

/* Classify a textual address: returns 4 and fills ip for a dotted-decimal IPv4 address,
 * 6 for a valid IPv6 address (ip untouched), -1 for anything else. */
int plat_parse_ip(const char *s, uint8_t ip[4]);

/* IPv4 addresses are 4 octets in network order; ports are host order. Return 0 on
 * success, -1 on failure. */
int plat_udp_bind4(plat_sock s, const uint8_t ip[4], uint16_t port);
int plat_udp_connect4(plat_sock s, const uint8_t ip[4], uint16_t port);
int plat_udp_local4(plat_sock s, uint8_t ip[4], uint16_t *port);

/* Send one datagram. Returns the byte count, or -1 if nothing was sent. Every error
 * is swallowed and changes no state, including the asynchronous ICMP ones; a send that
 * fails with a pending ICMP error is retried once. */
long plat_send(plat_sock s, const void *buf, size_t len);
/* Non-zero iff a send error (an errno; a Winsock code on Windows) may be a pending ICMP
 * error, which plat_send retries. */
int plat_send_errno_retry(int e);

/* Receive one datagram. Returns its length (>= 0), or PLAT_NONE when nothing is
 * queued. Per §7.6 every socket error is ignored: ICMP-derived errors (whatever errno
 * the kernel maps them to) are consumed and never returned. The only error returned is
 * PLAT_ERR, when the descriptor itself is unusable (EBADF, ENOTSOCK, EFAULT, EINVAL);
 * the caller treats that as a fatal socket error. */
#define PLAT_NONE (-1)
#define PLAT_ERR (-2)

/* After this many consecutive consumed errors in one plat_recv call it gives up and
 * returns PLAT_NONE, so a persistent non-fatal errno (ENOMEM) cannot spin the caller. */
#define PLAT_RECV_RETRY_MAX 16

/* Non-zero iff a recv errno means the descriptor itself is unusable. */
int plat_recv_errno_fatal(int e);
long plat_recv(plat_sock s, void *buf, size_t cap);
/* Where a datagram came from; zeros for what is not known. */
typedef struct {
    uint8_t  ip[4];   /* the sender, network order */
    uint16_t port;    /* the sender's UDP port, host order */
    unsigned ifindex; /* the interface that received it: plat_mdns_open sockets on POSIX only */
} plat_from;
/* plat_recv that also reports the sender. */
long plat_recv_from(plat_sock s, void *buf, size_t cap, plat_from *from);

#ifdef SNC_TESTING
/* Test seam: while plat_test_recv_errno is non-zero, plat_recv on plat_test_recv_sock
 * (PLAT_BAD_SOCK means every socket) behaves as if recv failed with that errno, without
 * touching the socket. plat_test_recv_injected counts the injected failures. */
extern atomic_int plat_test_recv_errno;
extern atomic_intptr_t plat_test_recv_sock;
extern atomic_int plat_test_recv_injected;
#endif

/* Wait up to timeout_ms for any of socks[0..n) to become readable. readable[i] is set
 * to 0 or 1. Returns the number readable (0 on timeout). A socket that is not usable any
 * more (closed behind the library's back) counts as readable: the read reports PLAT_ERR,
 * unless the number is another socket's by then, which is polled and read as it is.
 * A signal that interrupts the wait neither ends it nor starts it again.
 * A failure of the OS's poll counts as nothing readable, after a wait of timeout_ms, so
 * that a caller that polls again neither spins nor gives up on a transient error
 * (WSAPoll's unusable sockets are still found then). Only EFAULT (WSAEFAULT), after the
 * same wait, and an n out of range return -1. */
int plat_poll(const plat_sock *socks, int n, int timeout_ms, int *readable);

/* plat_poll for any n: the caller owns the scratch buffer, grown only by an explicit
 * plat_pollbuf_reserve (which may fail), so polling itself never allocates. n must not
 * exceed the reserved size, else -1. */
typedef struct {
    void  *p;
    size_t cap;
} plat_pollbuf;
int plat_pollbuf_reserve(plat_pollbuf *b, size_t n);
void plat_pollbuf_free(plat_pollbuf *b);
int plat_poll_buf(plat_pollbuf *b, const plat_sock *socks, int n, int timeout_ms, int *readable);

/* The wake socket: a loopback UDP pair used to interrupt plat_poll from another
 * thread. Poll w.rx; plat_wake_drain after it reads ready. */
typedef struct {
    plat_sock rx;
    plat_sock tx;
} plat_wake;

int plat_wake_open(plat_wake *w);
void plat_wake_close(plat_wake *w);
void plat_wake_send(plat_wake *w);
void plat_wake_drain(plat_wake *w);

/* Every IPv4 address and prefix length on every up interface, loopback included. An
 * entry whose netmask is missing or not a contiguous 0-32 prefix is skipped:
 * sn_source_rejected fails closed on such an entry, which would reject every device.
 * Returns a malloc'd array (free with free()), with *n set to its length (may be 0),
 * or NULL with *n == 0 on failure. */
sn_prefix *plat_local_prefixes(size_t *n);

/* One interface to browse on (plat_mdns_select). */
typedef struct {
    char     name[64];
    uint8_t  ip[4];  /* network order */
    unsigned index;  /* interface index, 0 when unknown */
} plat_iface;

/* One IPv4 address of one interface, as getifaddrs or GetAdaptersAddresses lists it: the
 * input of plat_mdns_select and plat_onlink, so the same filters run (and are tested) on
 * every platform. */
#define PLAT_IF_UP        0x1u
#define PLAT_IF_MULTICAST 0x2u
#define PLAT_IF_LOOPBACK  0x4u
#define PLAT_IF_P2P       0x8u
typedef struct {
    char     name[64];
    unsigned index; /* index of the interface with this name; 0 when unknown, then told apart by name */
    unsigned flags; /* PLAT_IF_* */
    uint8_t  ip[4]; /* network order */
    uint8_t  peer[4]; /* the address's other end when it has one, else ip */
    unsigned bits;    /* prefix length, of peer */
    unsigned link;    /* index of the interface that has the address, 0 when unknown */
} plat_ifaddr;

/* Every IPv4 address of every interface. Returns a malloc'd array (free with free()), with
 * *n set to its length (may be 0), or NULL with *n == 0 on failure. */
plat_ifaddr *plat_ifaddrs(size_t *n);

/* Whether an interface is one mDNS browses: up, multicast-capable, not loopback and not
 * point-to-point. */
static inline int plat_mdns_usable(unsigned flags)
{
    return (flags & PLAT_IF_UP) && (flags & PLAT_IF_MULTICAST) &&
           !(flags & (PLAT_IF_LOOPBACK | PLAT_IF_P2P));
}

/* One entry per interface that mDNS browses, with its first address. An alias label (eth0:1) is the
 * same interface: entries with the same non-zero index are one. out has room for n. */
static inline size_t plat_mdns_select(const plat_ifaddr *a, size_t n, plat_iface *out)
{
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        if (!plat_mdns_usable(a[i].flags)) continue;
        size_t j;
        for (j = 0; j < k; j++)
            if (a[i].index ? out[j].index == a[i].index : strcmp(out[j].name, a[i].name) == 0) break;
        if (j < k) continue;
        plat_iface *e = &out[k++];
        memcpy(e->name, a[i].name, sizeof e->name);
        e->name[sizeof e->name - 1] = 0;
        memcpy(e->ip, a[i].ip, 4);
        e->index = a[i].index;
    }
    return k;
}

static inline int plat_in_prefix(const uint8_t net[4], unsigned bits, const uint8_t ip[4])
{
    uint32_t x = 0;
    for (int i = 0; i < 4; i++) x = x << 8 | (uint32_t)(net[i] ^ ip[i]);
    return bits == 0 || x >> (32 - bits) == 0;
}

/* Whether src counts as an address on the link of the interface with this index (0 when
 * unknown: then this name; with no name, the one whose datagrams arrive with this index), by
 * the source-address test of RFC 6762 section 11: it is within the prefix of one of the
 * interface's addresses, or is one of this host's addresses or 127/8. It says nothing about
 * who sent the datagram: a source address can be forged. */
static inline int plat_onlink(const plat_ifaddr *a, size_t n, unsigned index, const char *name,
                              const uint8_t src[4])
{
    for (size_t i = 0; i < n; i++) {
        if (memcmp(a[i].ip, src, 4) == 0) return 1;
        int same = !name ? a[i].link == index : index ? a[i].index == index : strcmp(a[i].name, name) == 0;
        int self = (a[i].flags & PLAT_IF_LOOPBACK) && src[0] == 127;
        if ((same || self) && plat_in_prefix(a[i].peer, a[i].bits, src)) return 1;
    }
    return 0;
}

/* ---- Clocks ----------------------------------------------------------- */

uint64_t plat_mono_ms(void);
int64_t plat_real_ns(void);

/* ---- Threads ---------------------------------------------------------- */

typedef struct plat_thread plat_thread;
typedef struct plat_mutex plat_mutex;
typedef struct plat_cond plat_cond;

/* An identity that can be stored and compared with ==. */
typedef uint64_t plat_tid;

/* Return NULL on failure. */
plat_thread *plat_thread_start(void (*fn)(void *), void *arg);
void plat_thread_join(plat_thread *t); /* also frees t */
/* Let the thread end on its own and free t. Call it from the thread itself, or after it
 * has started running its function. */
void plat_thread_detach(plat_thread *t);
plat_tid plat_thread_self(void);

plat_mutex *plat_mutex_new(void);
void plat_mutex_free(plat_mutex *m);
void plat_mutex_lock(plat_mutex *m);
void plat_mutex_unlock(plat_mutex *m);

plat_cond *plat_cond_new(void);
void plat_cond_free(plat_cond *c);
void plat_cond_signal(plat_cond *c);
void plat_cond_broadcast(plat_cond *c);
/* Wait with m held. timeout_ms is relative, measured on the monotonic clock. Returns 0
 * when signalled (or spuriously woken) and 1 on timeout. */
int plat_cond_timedwait(plat_cond *c, plat_mutex *m, uint64_t timeout_ms);

#endif
