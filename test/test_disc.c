/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* Discovery through the real loop, with the mDNS sockets replaced by loopback UDP sockets
 * (snc_test_discover_socks) that the test feeds hand-built mDNS response packets. */
#include "shieldnet_client.h"
#include "disc.h"
#include "snc_test.h"
#include "test_net.h"

#include <errno.h>
#include <stdlib.h>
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

static const uint8_t LO[4] = { 127, 0, 0, 1 };

/* ---- a tiny mDNS response builder ------------------------------------- */

typedef struct {
    uint8_t  b[9000];
    size_t   n;
    unsigned an;
} pkt;

static void put16(pkt *p, unsigned v) { p->b[p->n++] = (uint8_t)(v >> 8); p->b[p->n++] = (uint8_t)v; }

static void pkt_init(pkt *p)
{
    memset(p, 0, sizeof *p);
    p->n = 12;
    p->b[2] = 0x84; /* response, authoritative */
}

static void put_name(pkt *p, const char *name)
{
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t l = dot ? (size_t)(dot - name) : strlen(name);
        p->b[p->n++] = (uint8_t)l;
        memcpy(p->b + p->n, name, l);
        p->n += l;
        name += l + (dot ? 1 : 0);
    }
    p->b[p->n++] = 0;
}

static unsigned g_ttl = 120; /* of the records rr_hdr writes */

/* After the name: type, class, ttl, a patched rdlen. Returns the rdata start offset. */
static size_t rr_hdr(pkt *p, unsigned type)
{
    put16(p, type);
    put16(p, 0x8001);
    put16(p, 0);
    put16(p, g_ttl); /* ttl */
    put16(p, 0);   /* rdlen, patched */
    p->an++;
    return p->n;
}

/* Start a record: the caller then writes rdata and calls rr_end with its start offset. */
static size_t rr_begin(pkt *p, const char *name, unsigned type)
{
    put_name(p, name);
    return rr_hdr(p, type);
}

static void rr_end(pkt *p, size_t start)
{
    size_t l = p->n - start;
    p->b[start - 2] = (uint8_t)(l >> 8);
    p->b[start - 1] = (uint8_t)l;
}

static void add_ptr(pkt *p, const char *svc, const char *target)
{
    size_t s = rr_begin(p, svc, 12);
    put_name(p, target);
    rr_end(p, s);
}

static void add_srv(pkt *p, const char *name, unsigned port, const char *host)
{
    size_t s = rr_begin(p, name, 33);
    put16(p, 0);
    put16(p, 0);
    put16(p, port);
    put_name(p, host);
    rr_end(p, s);
}

static void add_txt(pkt *p, const char *name, const char *const *kv)
{
    size_t s = rr_begin(p, name, 16);
    if (!kv[0]) p->b[p->n++] = 0;
    for (; *kv; kv++) {
        p->b[p->n++] = (uint8_t)strlen(*kv);
        memcpy(p->b + p->n, *kv, strlen(*kv));
        p->n += strlen(*kv);
    }
    rr_end(p, s);
}

static void add_a(pkt *p, const char *host, const uint8_t ip[4])
{
    size_t s = rr_begin(p, host, 1);
    memcpy(p->b + p->n, ip, 4);
    p->n += 4;
    rr_end(p, s);
}

/* PTR + SRV + TXT + A for one instance of a service, e.g. svc "_sled_s1._udp.local". */
static void add_device(pkt *p, const char *svc, const char *inst, unsigned port, const char *host,
                       const uint8_t ip[4], const char *const *txt)
{
    char fqn[256];
    snprintf(fqn, sizeof fqn, "%s.%s", inst, svc);
    add_ptr(p, svc, fqn);
    add_srv(p, fqn, port, host);
    add_txt(p, fqn, txt);
    add_a(p, host, ip);
}

static void pkt_done(pkt *p)
{
    p->b[6] = (uint8_t)(p->an >> 8);
    p->b[7] = (uint8_t)p->an;
}

/* ---- harness ----------------------------------------------------------- */

typedef struct {
    plat_sock rx;
    uint16_t  port;
} lsock;

static int lsock_open(lsock *l)
{
    l->rx = plat_udp_open();
    uint8_t ip[4];
    if (l->rx == PLAT_BAD_SOCK || plat_udp_bind4(l->rx, LO, 0) != 0 ||
        plat_udp_local4(l->rx, ip, &l->port) != 0)
        return 1;
    /* Queries (when the browse sends them) must not leave this host. */
    struct in_addr lo;
    memcpy(&lo, LO, 4);
    (void)setsockopt((int)l->rx, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&lo, sizeof lo);
    return 0;
}

/* The "responder": datagrams reach the browse from this socket's port, which the browse
 * is told to accept in place of 5353. */
typedef struct {
    plat_sock s;
    uint16_t  port;
} sender;

static sender g_snd = { PLAT_BAD_SOCK, 0 };

static int sender_open(sender *x)
{
    uint8_t ip[4];
    x->s = plat_udp_open();
    return x->s == PLAT_BAD_SOCK || plat_udp_bind4(x->s, LO, 0) != 0 ||
           plat_udp_local4(x->s, ip, &x->port) != 0;
}

static int send_via(sender *x, const lsock *to, pkt *p)
{
    pkt_done(p);
    if (x->s == PLAT_BAD_SOCK && sender_open(x) != 0) return 1;
    if (plat_udp_connect4(x->s, LO, to->port) != 0) return 1;
    return plat_send(x->s, p->b, p->n) != (long)p->n;
}

static int send_pkt(const lsock *to, pkt *p) { return send_via(&g_snd, to, p); }

typedef struct {
    snc_found f[128];
    int       n;
    snc_ctx  *ctx;
    int       in_cb_rc;
} rec;

static void on_found(void *ud, const snc_found *f)
{
    rec *r = ud;
    if (r->n < 128) r->f[r->n++] = *f;
    if (r->ctx) r->in_cb_rc = snc_discover(r->ctx, 10, on_found, r);
}

static int find(const rec *r, const char *inst, const char *ifname)
{
    for (int i = 0; i < r->n; i++)
        if (strcmp(r->f[i].instance, inst) == 0 && (!ifname || strcmp(r->f[i].ifname, ifname) == 0))
            return i;
    return -1;
}

#define BROWSE_MS 300

static int browse_q(snc_ctx *c, const lsock *l, const char *const *names, size_t n, rec *r,
                    int queries)
{
    plat_sock s[4];
    for (size_t i = 0; i < n; i++) s[i] = l[i].rx;
    if (g_snd.s == PLAT_BAD_SOCK && sender_open(&g_snd) != 0) return 1;
    snc_test_discover_socks(c, s, names, n, queries, g_snd.port);
    uint64_t t0 = plat_mono_ms();
    int rc = snc_discover(c, BROWSE_MS, on_found, r);
    uint64_t dt = plat_mono_ms() - t0;
    if (rc != SNC_OK || dt < BROWSE_MS - 20 || dt > 3000) {
        fprintf(stderr, "snc_discover rc=%d dt=%llu\n", rc, (unsigned long long)dt);
        return 1;
    }
    return 0;
}

static int browse(snc_ctx *c, const lsock *l, const char *const *names, size_t n, rec *r)
{
    return browse_q(c, l, names, n, r, 0);
}

static const char S1[] = "_sled_s1._udp.local";
static const char L1[] = "_sled_l1._udp.local";

/* A same-host mDNS responder: bound to UDP 5353 and joined to 224.0.0.251. It answers the
 * browse's own queries (from this host, not from port 5353) with one device, unicast. */
typedef struct {
    int        s;
    uint8_t    ip[4];      /* the A record */
    char       inst[64];
    atomic_int stop, answered;
    uint8_t    local[64][4]; /* this host's IPv4 addresses, the routed one first, no 127/8 */
    int        nlocal;
} responder;

static void responder_run(void *p)
{
    responder *r = p;
    static uint8_t b[9000];
    while (!atomic_load(&r->stop)) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        long n = recvfrom(r->s, (char *)b, sizeof b, 0, (struct sockaddr *)&from, &fl);
        if (n < 12 || (b[2] & 0x80)) continue; /* timeout, or a response */
        if (ntohs(from.sin_port) == 5353) continue; /* another responder's query */
        int mine = 0;
        for (int i = 0; i < r->nlocal; i++) mine |= memcmp(&from.sin_addr, r->local[i], 4) == 0;
        if (!mine) continue; /* never answer another host */
        const char *txt[] = { "type=s1", NULL };
        pkt q;
        pkt_init(&q);
        add_device(&q, S1, r->inst, 9000, "snc-e2e.local", r->ip, txt);
        pkt_done(&q);
        (void)sendto(r->s, (const char *)q.b, (int)q.n, 0, (struct sockaddr *)&from, fl);
        atomic_fetch_add(&r->answered, 1);
    }
}

/* ---- cases ------------------------------------------------------------- */

static int disc_parse_txt(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ipa[4] = { 192, 168, 1, 50 }, ipb[4] = { 192, 168, 1, 51 };
    const char *full[] = { "type=s1", "label=Kitchen strip", "caps=pixel,pts", NULL };
    const char *noneof[] = { "type=l1", NULL }; /* no label, no caps */
    const char *empty[] = { NULL };             /* a TXT record with no strings */
    pkt p;
    pkt_init(&p);
    add_device(&p, S1, "dev-a", 9000, "dev-a.local", ipa, full);
    add_device(&p, L1, "dev-b", 9001, "dev-b.local", ipb, noneof);
    add_device(&p, L1, "dev-c", 9002, "dev-c.local", ipb, empty);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 3);
    int a = find(&r, "dev-a", "testif"), b = find(&r, "dev-b", "testif"), cc = find(&r, "dev-c", NULL);
    CHECK(a >= 0 && b >= 0 && cc >= 0);
    CHECK(strcmp(r.f[a].label, "Kitchen strip") == 0);
    CHECK(strcmp(r.f[a].caps, "pixel,pts") == 0);
    CHECK(strcmp(r.f[a].addr, "192.168.1.50") == 0 && r.f[a].port == 9000);
    CHECK(strcmp(r.f[a].service, "_sled_s1._udp") == 0);
    CHECK(strcmp(r.f[a].host, "dev-a.local") == 0);
    CHECK(r.f[b].label[0] == 0 && r.f[b].caps[0] == 0);
    CHECK(strcmp(r.f[b].service, "_sled_l1._udp") == 0);
    CHECK(r.f[cc].label[0] == 0 && r.f[cc].caps[0] == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

static int disc_instance_verbatim(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    const char *uuid = "00000000-0000-0000-0000-AABBCCDDEEFF";
    pkt p;
    pkt_init(&p);
    add_device(&p, S1, "sled-kitchen", 9000, "h1.local", ip, txt);
    add_device(&p, S1, uuid, 9000, "h2.local", ip, txt);
    add_device(&p, S1, "  Padded Name ", 9000, "h3.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 3);
    CHECK(find(&r, "sled-kitchen", NULL) >= 0);
    CHECK(find(&r, uuid, NULL) >= 0);
    CHECK(find(&r, "  Padded Name ", NULL) >= 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* Issue 3, claim 1: a goodbye, an instance's PTR, SRV, TXT and A records re-sent with TTL 0
 * (RFC 6762 10.1), is not reported as a device found. */
static int issue3_goodbye_not_reported(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    pkt_init(&p);
    g_ttl = 0;
    add_device(&p, S1, "sled-leaving", 9000, "bye.local", ip, txt);
    g_ttl = 120;
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(find(&r, "sled-leaving", NULL) < 0); /* issue 3: the goodbye was reported */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* Issue 3, claim 2: a TTL-0 A record does not complete an entry whose PTR, SRV and TXT came
 * live. */
static int issue3_goodbye_a_not_completing(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 8 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    pkt_init(&p);
    add_ptr(&p, S1, "sled-half._sled_s1._udp.local");
    add_srv(&p, "sled-half._sled_s1._udp.local", 9000, "half.local");
    add_txt(&p, "sled-half._sled_s1._udp.local", txt);
    g_ttl = 0;
    add_a(&p, "half.local", ip);
    g_ttl = 120;
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(find(&r, "sled-half", NULL) < 0); /* issue 3: completed by a withdrawn address */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* Issue 3, claim 2, a second record type: a TTL-0 SRV does not complete an entry whose PTR,
 * TXT and A came live. */
static int issue3_goodbye_srv_not_completing(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 10 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    pkt_init(&p);
    add_ptr(&p, S1, "sled-nosrv._sled_s1._udp.local");
    g_ttl = 0;
    add_srv(&p, "sled-nosrv._sled_s1._udp.local", 9000, "nosrv.local");
    g_ttl = 120;
    add_txt(&p, "sled-nosrv._sled_s1._udp.local", txt);
    add_a(&p, "nosrv.local", ip);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(find(&r, "sled-nosrv", NULL) < 0); /* issue 3: completed by a withdrawn SRV */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* Issue 3, claim 2, a third record type: a TTL-0 TXT does not complete an entry whose PTR, SRV
 * and A came live. */
static int issue3_goodbye_txt_not_completing(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 11 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    pkt_init(&p);
    add_ptr(&p, S1, "sled-notxt._sled_s1._udp.local");
    add_srv(&p, "sled-notxt._sled_s1._udp.local", 9000, "notxt.local");
    g_ttl = 0;
    add_txt(&p, "sled-notxt._sled_s1._udp.local", txt);
    g_ttl = 120;
    add_a(&p, "notxt.local", ip);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(find(&r, "sled-notxt", NULL) < 0); /* issue 3: completed by a withdrawn TXT */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* Guard: in the same datagram as a goodbye, a device whose records have the smallest live TTL,
 * 1, is still found: only TTL 0 is a goodbye, and the rest of the datagram is still read. */
static int issue3_live_beside_goodbye(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 9 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    pkt_init(&p);
    g_ttl = 0;
    add_device(&p, S1, "sled-leaving", 9000, "bye.local", ip, txt);
    g_ttl = 1;
    add_device(&p, S1, "sled-staying", 9000, "stay.local", ip, txt);
    g_ttl = 120;
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(find(&r, "sled-staying", NULL) >= 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

static int disc_service_filter(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "path=/", NULL };
    pkt p;
    pkt_init(&p);
    add_device(&p, "_http._tcp.local", "printer", 80, "printer.local", ip, txt);
    add_device(&p, S1, "sled-ok", 9000, "ok.local", ip, txt);
    add_device(&p, "_sled_s1._tcp.local", "wrong-proto", 9000, "wp.local", ip, txt);
    add_device(&p, "_sled_x1._udp.local", "x1-board", 9001, "x1.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 2);
    CHECK(find(&r, "sled-ok", NULL) >= 0);
    CHECK(find(&r, "x1-board", NULL) >= 0); /* _sled_x1._udp is a default type */
    CHECK(strcmp(r.f[find(&r, "x1-board", NULL)].service, "_sled_x1._udp") == 0);
    CHECK(find(&r, "printer", NULL) < 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* snc_discover_services browses the application's types only: a custom device's own
 * type is found, matched without regard to letter case, and the default types are not. */
static int disc_custom_services(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "caps=pixel", NULL };
    pkt p;
    pkt_init(&p);
    add_device(&p, "_ACME-led._udp.local", "acme-1", 7000, "acme1.local", ip, txt);
    add_device(&p, "_panel_2._udp.local", "panel-1", 7001, "panel1.local", ip, txt);
    add_device(&p, S1, "sled-s1", 9000, "s1.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    plat_sock s[1] = { l.rx };
    if (g_snd.s == PLAT_BAD_SOCK) CHECK(sender_open(&g_snd) == 0);
    snc_test_discover_socks(c, s, names, 1, 0, g_snd.port);
    const char *const mine[] = { "_acme-led._udp", "_panel_2._udp" };
    CHECK(snc_discover_services(c, mine, 2, BROWSE_MS, on_found, &r) == SNC_OK);
    CHECK(r.n == 2);
    int a = find(&r, "acme-1", NULL);
    CHECK(a >= 0 && strcmp(r.f[a].service, "_ACME-led._udp") == 0 && r.f[a].port == 7000);
    CHECK(find(&r, "panel-1", NULL) >= 0);
    CHECK(find(&r, "sled-s1", NULL) < 0); /* not in this list */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* A malformed list is refused with SNC_EARG before anything is sent or opened. */
static int disc_services_args(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    CHECK(c);
    rec r = { .n = 0 };
    const char *const ok[] = { "_sled_s1._udp" };
    CHECK(snc_discover_services(NULL, ok, 1, 10, on_found, &r) == SNC_EARG);
    CHECK(snc_discover_services(c, ok, 1, 10, NULL, &r) == SNC_EARG);
    CHECK(snc_discover_services(c, NULL, 1, 10, on_found, &r) == SNC_EARG);
    CHECK(snc_discover_services(c, ok, 0, 10, on_found, &r) == SNC_EARG);
    const char *const nine[] = { "_a._udp", "_b._udp", "_c._udp", "_d._udp", "_e._udp",
                                 "_f._udp", "_g._udp", "_h._udp", "_i._udp" };
    CHECK(snc_discover_services(c, nine, SNC_DISCOVER_SERVICES_MAX + 1, 10, on_found, &r) == SNC_EARG);
    static const char *const bad[] = {
        "_sled_s1._tcp",        /* ShieldNet is UDP */
        "sled_s1._udp",         /* no leading underscore */
        "_sled_s1._udp.local",  /* without .local */
        "_sled_s1._udp.",       /* nor a trailing dot */
        "_._udp",               /* an empty name */
        "_0123456789abcdef._udp", /* 16 characters */
        "_two words._udp",
        "_sled.s1._udp",
        "_sled_s1",
        "",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        const char *one[] = { bad[i] };
        if (snc_discover_services(c, one, 1, 10, on_found, &r) != SNC_EARG) {
            fprintf(stderr, "accepted \"%s\"\n", bad[i]);
            return 1;
        }
    }
    const char *const mixed[] = { "_sled_s1._udp", NULL };
    CHECK(snc_discover_services(c, mixed, 2, 10, on_found, &r) == SNC_EARG);
    CHECK(r.n == 0);
    snc_ctx_free(c);
    return 0;
}

/* ---- service type enumeration (sled 8) --------------------------------------- */

static const char ENUM[] = "_services._dns-sd._udp.local";

/* A device of type svc ("_x._udp.local"), its own datagram. */
static int send_typed(const lsock *l, const char *svc, const char *inst)
{
    const uint8_t ip[4] = { 10, 0, 0, 9 };
    const char *txt[] = { "caps=pixel", NULL };
    char host[96];
    snprintf(host, sizeof host, "%s.local", inst);
    pkt p;
    pkt_init(&p);
    add_device(&p, svc, inst, 9100, host, ip, txt);
    return send_pkt(l, &p);
}

/* Enumeration answers, one datagram: the PTR records of _services._dns-sd._udp.local. */
static int send_enum(const lsock *l, const char *const *types, size_t n)
{
    pkt p;
    pkt_init(&p);
    for (size_t i = 0; i < n; i++) add_ptr(&p, ENUM, types[i]);
    return send_pkt(l, &p);
}

/* snc_discover browses the ShieldLED types the link enumerates, in any case, from the answer on;
 * snc_discover_services does not enumerate. */
static int disc_enum_family(void)
{
    for (int dflt = 1; dflt >= 0; dflt--) {
        snc_ctx *c = snc_ctx_new(NULL);
        lsock l;
        CHECK(c && lsock_open(&l) == 0);
        CHECK(send_typed(&l, "_sled_s3._udp.local", "early") == 0); /* before the answer */
        const char *types[] = { "_sled_s3._udp.local", "_SLED_Q7._UDP.local." };
        CHECK(send_enum(&l, types, 2) == 0);
        CHECK(send_typed(&l, "_sled_s3._udp.local", "3f9a1c2e-7b40-8d15-a6e2-24ec4a1b2c3d") == 0);
        CHECK(send_typed(&l, "_sled_q7._udp.local", "q7-dev") == 0);
        rec r = { .n = 0 };
        const char *names[] = { "testif" };
        if (dflt) {
            CHECK(browse(c, &l, names, 1, &r) == 0);
            CHECK(r.n == 2);
            int a = find(&r, "3f9a1c2e-7b40-8d15-a6e2-24ec4a1b2c3d", "testif");
            CHECK(a >= 0 && strcmp(r.f[a].service, "_sled_s3._udp") == 0 && r.f[a].port == 9100);
            CHECK(find(&r, "q7-dev", NULL) >= 0);
            CHECK(find(&r, "early", NULL) < 0);
        } else {
            plat_sock s[1] = { l.rx };
            if (g_snd.s == PLAT_BAD_SOCK) CHECK(sender_open(&g_snd) == 0);
            snc_test_discover_socks(c, s, names, 1, 0, g_snd.port);
            const char *const mine[] = { "_sled_s1._udp" };
            CHECK(snc_discover_services(c, mine, 1, BROWSE_MS, on_found, &r) == SNC_OK);
            CHECK(r.n == 0);
        }
        snc_ctx_free(c);
        plat_sock_close(l.rx);
    }
    return 0;
}

/* An enumerated type that is not "_sled_<family>._udp" is not browsed. */
static int disc_enum_other_types(void)
{
    static const char *const other[] = {
        "_http._tcp.local", "_printer._udp.local", "_sled_s3._tcp.local", "_sledx_s3._udp.local",
        "_xsled_s3._udp.local", "_sled-s3._udp.local", "sled_s3._udp.local",
    };
    const size_t n = sizeof other / sizeof *other;
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    CHECK(send_enum(&l, other, n) == 0);
    for (size_t i = 0; i < n; i++) {
        char inst[16];
        snprintf(inst, sizeof inst, "other%zu", i);
        CHECK(send_typed(&l, other[i], inst) == 0);
    }
    CHECK(send_typed(&l, S1, "sled-ok") == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 1 && find(&r, "sled-ok", NULL) == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* Malformed and overlong enumerated names take no room, nor do types already browsed; of the
 * rest, the first DISC_ENUM_MAX are browsed and the others are not. */
static int disc_enum_bounded(void)
{
    char l63[80], l64[80], deep[300];
    memset(l63, 'a', 63); /* "_sled_aaa...", a 63-octet label */
    memset(l64, 'a', 64); /* and a 64-octet one, too long */
    memcpy(l63, "_sled_", 6);
    memcpy(l64, "_sled_", 6);
    strcpy(l63 + 63, "._udp.local");
    strcpy(l64 + 64, "._udp.local");
    size_t dn = 0; /* more than 255 octets in all */
    for (int i = 0; i < 30; i++) dn += (size_t)snprintf(deep + dn, sizeof deep - dn, "abcdefgh.");
    snprintf(deep + dn, sizeof deep - dn, "_sled_d1._udp.local");
    const char *bad[] = {
        "_sled_._udp.local",            /* an empty family */
        "_sled_abcdefghijk._udp.local", /* 11 characters */
        "_sled_s-3._udp.local",
        "_sled_s_3._udp.local",
        "_sled_s3._udp.example",        /* not .local */
        "_sled_s3._udp",
        "_sled_s3.x._udp.local",
        "x._sled_s3._udp.local",        /* an instance, not a type */
        "_sled_s3._udp.local.local",
        l63, l64, deep,
    };
    const size_t nbad = sizeof bad / sizeof *bad;
    enum { NGOOD = DISC_ENUM_MAX + 8 };
    static char good[NGOOD][32];
    const char *seq[2 * NGOOD + 4];
    size_t ns = 0;
    seq[ns++] = "_sled_s1._udp.local"; /* browsed already */
    seq[ns++] = "_SLED_L1._udp.local";
    for (int i = 0; i < NGOOD; i++) {
        snprintf(good[i], sizeof good[i], "_sled_e%02d._udp.local", i);
        seq[ns++] = good[i];
        if (i < 2) seq[ns++] = i ? "_SLED_E01._UDP.local" : good[0]; /* again */
    }
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    CHECK(send_enum(&l, bad, nbad) == 0);
    for (size_t i = 0; i < nbad; i++) CHECK(send_enum(&l, &bad[i], 1) == 0); /* each alone too */
    CHECK(send_enum(&l, seq, ns) == 0);
    for (int i = 0; i < NGOOD; i++) {
        char inst[16];
        snprintf(inst, sizeof inst, "e%02d", i);
        CHECK(send_typed(&l, good[i], inst) == 0);
    }
    CHECK(send_typed(&l, "_sled_abcdefghijk._udp.local", "eleven") == 0);
    CHECK(send_typed(&l, "_sled_s_3._udp.local", "underscore") == 0);
    CHECK(send_typed(&l, L1, "l1-dev") == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    for (int i = 0; i < NGOOD; i++) {
        char inst[16];
        snprintf(inst, sizeof inst, "e%02d", i);
        if ((find(&r, inst, NULL) >= 0) != (i < DISC_ENUM_MAX)) {
            fprintf(stderr, "%s %sfound\n", inst, i < DISC_ENUM_MAX ? "not " : "");
            return 1;
        }
    }
    CHECK(find(&r, "l1-dev", NULL) >= 0);
    CHECK(r.n == DISC_ENUM_MAX + 1);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* With nothing answering the enumeration, snc_discover still finds the s1, l1 and x1 devices,
 * asking for them itself. */
static int disc_enum_silent(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    CHECK(send_typed(&l, S1, "s1-dev") == 0);
    CHECK(send_typed(&l, L1, "l1-dev") == 0);
    CHECK(send_typed(&l, "_sled_x1._udp.local", "x1-dev") == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse_q(c, &l, names, 1, &r, 1) == 0);
    CHECK(r.n == 3);
    CHECK(find(&r, "s1-dev", NULL) >= 0 && find(&r, "l1-dev", NULL) >= 0 && find(&r, "x1-dev", NULL) >= 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

static int disc_per_interface(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l[2];
    CHECK(c && lsock_open(&l[0]) == 0 && lsock_open(&l[1]) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    for (int k = 0; k < 2; k++) {
        pkt p;
        pkt_init(&p);
        add_device(&p, S1, "same-dev", 9000, "same.local", ip, txt);
        CHECK(send_pkt(&l[k], &p) == 0);
    }
    pkt p; /* the same answer again on one socket: still reported once */
    pkt_init(&p);
    add_device(&p, S1, "same-dev", 9000, "same.local", ip, txt);
    CHECK(send_pkt(&l[0], &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "eth0", "wlan0" };
    CHECK(browse(c, l, names, 2, &r) == 0);
    CHECK(r.n == 2);
    CHECK(find(&r, "same-dev", "eth0") >= 0 && find(&r, "same-dev", "wlan0") >= 0);
    snc_ctx_free(c);
    plat_sock_close(l[0].rx);
    plat_sock_close(l[1].rx);
    return 0;
}

static int disc_record_order(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 9 };
    const char *txt[] = { "label=x", NULL };
    pkt p;
    /* A before SRV and TXT, in one packet: reported. */
    pkt_init(&p);
    add_ptr(&p, S1, "early-a." "_sled_s1._udp.local");
    add_a(&p, "early-a.local", ip);
    add_srv(&p, "early-a._sled_s1._udp.local", 9000, "early-a.local");
    add_txt(&p, "early-a._sled_s1._udp.local", txt);
    CHECK(send_pkt(&l, &p) == 0);
    /* SRV and TXT but no A anywhere: not reported. */
    pkt_init(&p);
    add_ptr(&p, S1, "no-a._sled_s1._udp.local");
    add_srv(&p, "no-a._sled_s1._udp.local", 9000, "no-a.local");
    add_txt(&p, "no-a._sled_s1._udp.local", txt);
    CHECK(send_pkt(&l, &p) == 0);
    /* SRV and A but no TXT: not reported. */
    pkt_init(&p);
    add_ptr(&p, S1, "no-txt._sled_s1._udp.local");
    add_srv(&p, "no-txt._sled_s1._udp.local", 9000, "no-txt.local");
    add_a(&p, "no-txt.local", ip);
    CHECK(send_pkt(&l, &p) == 0);
    /* The four records in four packets: reported once. */
    pkt_init(&p);
    add_ptr(&p, S1, "split._sled_s1._udp.local");
    CHECK(send_pkt(&l, &p) == 0);
    pkt_init(&p);
    add_srv(&p, "split._sled_s1._udp.local", 9000, "split.local");
    CHECK(send_pkt(&l, &p) == 0);
    pkt_init(&p);
    add_txt(&p, "split._sled_s1._udp.local", txt);
    CHECK(send_pkt(&l, &p) == 0);
    pkt_init(&p);
    add_a(&p, "split.local", ip);
    CHECK(send_pkt(&l, &p) == 0);
    /* A packet with QR clear is a query, not a response: ignored. */
    pkt_init(&p);
    p.b[2] = 0;
    add_device(&p, S1, "a-query", 9000, "q.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 2);
    CHECK(find(&r, "early-a", NULL) >= 0 && find(&r, "split", NULL) >= 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

static int disc_deadlk_in_callback(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    pkt_init(&p);
    add_device(&p, S1, "dev", 9000, "dev.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0, .ctx = c, .in_cb_rc = 12345 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 1 && r.in_cb_rc == SNC_EDEADLK);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

typedef struct {
    snc_ctx *c;
    int      rc;
} bg;

static atomic_int g_started;

static void on_found_flag(void *ud, const snc_found *f)
{
    (void)ud; (void)f;
    atomic_store(&g_started, 1);
}

static void bg_run(void *p)
{
    bg *b = p;
    b->rc = snc_discover(b->c, 600, on_found_flag, NULL);
}

static int disc_busy(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    pkt_init(&p);
    add_device(&p, S1, "dev", 9000, "dev.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    plat_sock s[1] = { l.rx };
    const char *names[] = { "testif" };
    CHECK(g_snd.s != PLAT_BAD_SOCK || sender_open(&g_snd) == 0);
    snc_test_discover_socks(c, s, names, 1, 0, g_snd.port);
    bg b = { .c = c, .rc = 12345 };
    atomic_store(&g_started, 0);
    plat_thread *t = plat_thread_start(bg_run, &b);
    CHECK(t);
    /* The found callback runs inside the browse: from then on it is certainly in flight. */
    for (int i = 0; i < 300 && !atomic_load(&g_started); i++) usleep(10000);
    CHECK(atomic_load(&g_started));
    rec r2 = { .n = 0 };
    int busy = snc_discover(c, 10, on_found, &r2) == SNC_EBUSY;
    plat_thread_join(t);
    CHECK(busy);
    CHECK(b.rc == SNC_OK);
    CHECK(snc_discover(c, 1, NULL, NULL) == SNC_EARG);
    CHECK(snc_discover(NULL, 1, on_found, NULL) == SNC_EARG);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

static void put_ptr16(pkt *p, size_t off) { put16(p, 0xC000u | (unsigned)off); }

/* The production path (queries on) and one packet in the compressed form real responders
 * write: the instance name points back into the service name, SRV/TXT/A names point at
 * earlier names. The follow-up queries the browse sends while it parses must not touch the
 * packet being parsed. */
static int disc_compressed_single_packet(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 172, 16, 3, 4 };
    pkt p;
    pkt_init(&p);
    size_t o_svc = p.n;
    put_name(&p, S1);
    size_t o_udp = o_svc + 1 + 8, o_local = o_udp + 1 + 4;
    size_t st = rr_hdr(&p, 12);
    size_t o_fqn = p.n;
    p.b[p.n++] = 5;
    memcpy(p.b + p.n, "dev-z", 5);
    p.n += 5;
    put_ptr16(&p, o_svc);
    rr_end(&p, st);
    put_ptr16(&p, o_fqn);
    st = rr_hdr(&p, 33);
    put16(&p, 0);
    put16(&p, 0);
    put16(&p, 9000);
    size_t o_host = p.n;
    p.b[p.n++] = 5;
    memcpy(p.b + p.n, "hostz", 5);
    p.n += 5;
    put_ptr16(&p, o_local);
    rr_end(&p, st);
    put_ptr16(&p, o_fqn);
    st = rr_hdr(&p, 16);
    const char *kv = "label=Zed";
    p.b[p.n++] = (uint8_t)strlen(kv);
    memcpy(p.b + p.n, kv, strlen(kv));
    p.n += strlen(kv);
    rr_end(&p, st);
    put_ptr16(&p, o_host);
    st = rr_hdr(&p, 1);
    memcpy(p.b + p.n, ip, 4);
    p.n += 4;
    rr_end(&p, st);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse_q(c, &l, names, 1, &r, 1) == 0);
    CHECK(r.n == 1);
    CHECK(strcmp(r.f[0].instance, "dev-z") == 0 && strcmp(r.f[0].host, "hostz.local") == 0);
    CHECK(strcmp(r.f[0].addr, "172.16.3.4") == 0 && r.f[0].port == 9000);
    CHECK(strcmp(r.f[0].label, "Zed") == 0 && strcmp(r.f[0].service, "_sled_s1._udp") == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

static void junk_a(pkt *p, int base, int n)
{
    const uint8_t ip[4] = { 6, 6, 6, 6 };
    for (int i = 0; i < n; i++) {
        char nm[64];
        snprintf(nm, sizeof nm, "junk%d.local", base + i);
        add_a(p, nm, ip);
    }
}

static int disc_junk_a_records(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    for (int k = 0; k < 25; k++) { /* 1000 unreferenced A records */
        pkt_init(&p);
        junk_a(&p, k * 40, 40);
        CHECK(send_pkt(&l, &p) == 0);
    }
    pkt_init(&p);
    junk_a(&p, 5000, 30);
    add_device(&p, S1, "real", 9000, "real.local", ip, txt);
    junk_a(&p, 6000, 30);
    CHECK(send_pkt(&l, &p) == 0);
    rec r = { .n = 0 };
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 1 && find(&r, "real", NULL) == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* 100 devices: more than the 64 entries and 32 hosts the first cut tracked. */
static int disc_many_devices(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const char *txt[] = { "type=s1", NULL };
    for (int base = 0; base < 100; base += 8) { /* 100 devices, 8 per packet */
        pkt p;
        pkt_init(&p);
        for (int i = base; i < base + 8 && i < 100; i++) {
            char inst[32], host[32];
            uint8_t ip[4] = { 10, 1, (uint8_t)(i / 250), (uint8_t)(i % 250 + 1) };
            snprintf(inst, sizeof inst, "dev-%03d", i);
            snprintf(host, sizeof host, "h%03d.local", i);
            add_device(&p, S1, inst, 9000, host, ip, txt);
        }
        CHECK(send_pkt(&l, &p) == 0);
    }
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 100);
    for (int i = 0; i < 100; i++) {
        char inst[32];
        snprintf(inst, sizeof inst, "dev-%03d", i);
        CHECK(find(&r, inst, NULL) >= 0);
    }
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* More forged, never-completed PTRs than the table holds must not keep a real device out. */
static int disc_table_eviction(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    for (int k = 0; k < 25; k++) { /* 25 x 30 = 750 incomplete entries */
        pkt_init(&p);
        for (int i = 0; i < 30; i++) {
            char fqn[64];
            snprintf(fqn, sizeof fqn, "forged%d._sled_s1._udp.local", k * 30 + i);
            add_ptr(&p, S1, fqn);
        }
        CHECK(send_pkt(&l, &p) == 0);
    }
    pkt_init(&p);
    add_device(&p, S1, "real", 9000, "real.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 1 && find(&r, "real", NULL) == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* mDNS responses come from port 5353; anything else is dropped. */
static int disc_wrong_source_port(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    sender other = { PLAT_BAD_SOCK, 0 };
    CHECK(sender_open(&other) == 0);
    pkt p;
    pkt_init(&p);
    add_device(&p, S1, "bad-src", 9000, "bad.local", ip, txt);
    CHECK(send_via(&other, &l, &p) == 0);
    pkt_init(&p);
    add_device(&p, S1, "good-src", 9000, "good.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(r.n == 1 && find(&r, "good-src", NULL) == 0);
    plat_sock_close(other.s);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

static int disc_oversize_datagram(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    static const struct {
        size_t len;
        const char *inst, *host;
    } big[] = { { 9001, "big-9001", "big-9001.local" }, { 65507, "big-65507", "big-65507.local" } };
    static uint8_t out[65507];
    pkt p;
    CHECK(g_snd.s != PLAT_BAD_SOCK || sender_open(&g_snd) == 0);
    test_sock_big_buffers(l.rx);
    test_sock_big_buffers(g_snd.s);
    CHECK(plat_udp_connect4(g_snd.s, LO, l.port) == 0);
    for (size_t i = 0; i < sizeof big / sizeof *big; i++) {
        pkt_init(&p);
        add_device(&p, S1, big[i].inst, 9000, big[i].host, ip, txt);
        pkt_done(&p);
        memset(out, 0, sizeof out);
        memcpy(out, p.b, p.n);
        CHECK(plat_send(g_snd.s, out, big[i].len) == (long)big[i].len);
    }
    pkt_init(&p);
    add_device(&p, S1, "after-big", 9000, "after.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    CHECK(find(&r, "after-big", NULL) >= 0);
    /* The oversized ones: cut to the buffer and read as that on POSIX, dropped on Windows. */
#ifdef _WIN32
    CHECK(r.n == 1);
#else
    CHECK(r.n == 3 && find(&r, "big-9001", NULL) >= 0 && find(&r, "big-65507", NULL) >= 0);
#endif
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* ---- the address list ------------------------------------------------------- */

typedef struct {
    plat_ifaddr a[20];
    size_t      n;
} addr_list;

static uint8_t    g_open_as[4]; /* not 0: what the browse's sockets are opened for instead */
static addr_list *_Atomic g_addrs; /* what plat_ifaddrs returns; NULL: the host's own list */
static atomic_int g_addrs_fail, g_addrs_calls;

plat_ifaddr *__real_plat_ifaddrs(size_t *n);
plat_ifaddr *__wrap_plat_ifaddrs(size_t *n);
plat_ifaddr *__wrap_plat_ifaddrs(size_t *n)
{
    *n = 0;
    int fail = atomic_load(&g_addrs_fail);
    const addr_list *l = atomic_load(&g_addrs);
    atomic_fetch_add(&g_addrs_calls, 1); /* last: a test changes them once it sees the count */
    if (fail) return NULL;
    if (!l) return __real_plat_ifaddrs(n);
    plat_ifaddr *a = calloc(l->n + 1, sizeof *a);
    if (!a) return NULL;
    memcpy(a, l->a, l->n * sizeof *a);
    *n = l->n;
    return a;
}

/* The tests' sender is 127.0.0.1: on the link of an ON_LINK address (127.8.8.8/8), not of an OFF_LINK one. */
#define ON_LINK(name, idx) { name, idx, PLAT_IF_UP | PLAT_IF_MULTICAST, { 127, 8, 8, 8 }, { 127, 8, 8, 8 }, 8 }
#define OFF_LINK(name, idx) { name, idx, PLAT_IF_UP | PLAT_IF_MULTICAST, { 10, 77, 0, 2 }, { 10, 77, 0, 2 }, 24 }

static int send_device(const lsock *l, const char *inst)
{
    const uint8_t ip[4] = { 10, 77, 0, 9 };
    const char *txt[] = { "type=s1", NULL };
    char host[64];
    snprintf(host, sizeof host, "%s.local", inst);
    pkt p;
    pkt_init(&p);
    add_device(&p, S1, inst, 9000, host, ip, txt);
    return send_pkt(l, &p);
}

/* An answer from an address outside the interface's prefixes is dropped unparsed, and costs
 * no reading of the address list but the round's; the same answer from within them is taken. */
static int disc_off_link_source(void)
{
    static addr_list off = { { OFF_LINK("testif", 0) }, 1 }, on_l = { { ON_LINK("testif", 0) }, 1 };
    const char *names[] = { "testif" };
    on_l.a[0].link = 7; /* these sockets do not report the arrival interface */
    for (int on = 0; on < 2; on++) {
        snc_ctx *c = snc_ctx_new(NULL);
        lsock l;
        CHECK(c && lsock_open(&l) == 0);
        atomic_store(&g_addrs, on ? &on_l : &off);
        atomic_store(&g_addrs_calls, 0);
        for (int i = 0; i < 5; i++) CHECK(send_device(&l, "dev") == 0);
        static rec r;
        memset(&r, 0, sizeof r);
        CHECK(browse(c, &l, names, 1, &r) == 0);
        disc_stats ds;
        snc_test_disc_stats(c, &ds);
        CHECK(r.n == on);
        CHECK((ds.max_pump_records > 0) == on);
        CHECK(atomic_load(&g_addrs_calls) == 1);
        snc_ctx_free(c);
        plat_sock_close(l.rx);
    }
    return 0;
}

/* Each socket takes answers from its own interface's link only. */
static int disc_off_link_per_interface(void)
{
    static addr_list two = { { ON_LINK("near0", 0), OFF_LINK("far0", 0) }, 2 };
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l[2];
    CHECK(c && lsock_open(&l[0]) == 0 && lsock_open(&l[1]) == 0);
    atomic_store(&g_addrs, &two);
    CHECK(send_device(&l[0], "dev") == 0 && send_device(&l[1], "dev") == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "near0", "far0" };
    CHECK(browse(c, l, names, 2, &r) == 0);
    CHECK(r.n == 1 && find(&r, "dev", "near0") == 0);
    snc_ctx_free(c);
    plat_sock_close(l[0].rx);
    plat_sock_close(l[1].rx);
    return 0;
}

/* A browse's own sockets know their interface by its index: an alias label carries another
 * name. On POSIX the interface an answer arrives on (here lo) must have the source on its link
 * too. One answer sent from this host to this host, at the routed interface's socket. */
static int disc_off_link_by_index(void)
{
    uint8_t ip[4], any[4];
    plat_ifaddr ri;
    if (test_routed_iface(ip, &ri) != 0) return 77; /* no routed interface here */
    if (!(ri.flags & PLAT_IF_UP) || !(ri.flags & PLAT_IF_MULTICAST) ||
        (ri.flags & (PLAT_IF_LOOPBACK | PLAT_IF_P2P)))
        return 77; /* the default route is not an mDNS interface (e.g. a VPN) */
    memcpy(g_open_as, ip, 4); /* the interface has another address in the case's list */
#ifndef _WIN32
    memcpy(ip, LO, 4); /* bound to any address */
#endif
    for (int k2 = 0; k2 < 4; k2++) {
        static addr_list al = { { { "alias:1", 0, PLAT_IF_UP, { 0 }, { 0 }, 24 },
                                  { "arrival", 0, PLAT_IF_UP, { 0 }, { 0 }, 24 },
                                  OFF_LINK("own", 0) }, 3 };
        int own_ok = k2 & 1, arrival_ok = k2 >> 1;
#ifdef _WIN32
        int on = own_ok; /* the socket is bound to the interface's address */
        al.a[1].link = ri.index + 2000;
        (void)arrival_ok;
#else
        int on = own_ok && arrival_ok;
        al.a[1].link = arrival_ok ? if_nametoindex("lo") : ri.index + 2000;
#endif
        al.a[2].index = ri.index;
        al.a[0].index = al.a[0].link = own_ok ? ri.index : ri.index + 1000;
        memcpy(al.a[0].ip, ip, 4);
        al.a[0].ip[3] ^= 1; /* a neighbour: this host is told by the prefix alone */
        memcpy(al.a[0].peer, al.a[0].ip, 4);
        memcpy(al.a[1].ip, al.a[0].ip, 4);
        memcpy(al.a[1].peer, al.a[0].ip, 4);
        atomic_store(&g_addrs, &al);
        sender x = { plat_udp_open(), 0 };
        CHECK(x.s != PLAT_BAD_SOCK && plat_udp_bind4(x.s, ip, 0) == 0);
        uint8_t xip[4];
        CHECK(plat_udp_local4(x.s, xip, &x.port) == 0);
        static rec r;
        memset(&r, 0, sizeof r);
        const char *const svc[] = { "_sled_s1._udp" };
        snc_disc *d = disc_new(on_found, &r, 0, x.port, svc, 1);
        atomic_store(&g_addrs_calls, 0);
        CHECK(d && disc_open_ifaces(d) == 1);
        CHECK(atomic_load(&g_addrs_calls) == 1); /* not left to the I/O thread */
        uint16_t port;
        CHECK(plat_udp_local4(disc_sock(d, 0), any, &port) == 0);
        pkt p;
        pkt_init(&p);
        const char *txt[] = { "type=s1", NULL };
        add_device(&p, S1, "dev", 9000, "dev.local", ip, txt);
        pkt_done(&p);
        CHECK(plat_udp_connect4(x.s, ip, port) == 0 && plat_send(x.s, p.b, p.n) == (long)p.n);
        uint64_t now = plat_mono_ms();
        for (uint64_t end = now + 300; now < end && !r.n; now = plat_mono_ms()) {
            disc_pump(d, now);
            usleep(5000);
        }
        CHECK(r.n == on);
        disc_free(d);
        plat_sock_close(x.s);
    }
    return 0;
}

/* A socket whose interface has no index (an alias label that does not resolve to one) goes by
 * its name; on POSIX the source must also be on the link of the interface the answer arrives on
 * (here lo), by this address, if it is that interface's, or another. */
static int disc_off_link_by_name(void)
{
    static addr_list l[] = {
        { { OFF_LINK("vip", 0) }, 1 },
        { { ON_LINK("vip", 0) }, 1 },
        { { ON_LINK("vip", 0) }, 1 },                       /* its interface is not known */
        { { ON_LINK("vip", 0) }, 1 },                       /* or is not lo */
        { { ON_LINK("vip", 0), ON_LINK("other", 0) }, 2 },  /* another address is lo's */
        { { OFF_LINK("vip", 0), ON_LINK("other", 0) }, 2 },
        { { ON_LINK("vip", 0), OFF_LINK("other", 0) }, 2 },
    };
#ifdef _WIN32
    static const int want[] = { 0, 1, 1, 1, 1, 0, 1 };
#else
    static const int want[] = { 0, 1, 0, 0, 1, 0, 0 };
    unsigned lo = if_nametoindex("lo");
    l[0].a[0].link = l[1].a[0].link = lo;
    l[3].a[0].link = lo + 1000;
    l[4].a[1].link = l[5].a[1].link = l[6].a[1].link = lo;
#endif
    for (int v = 0; v < 7; v++) {
        plat_sock s = plat_mdns_open(LO); /* reports the arrival interface on POSIX */
        if (s == PLAT_BAD_SOCK) {
            fprintf(stderr, "cannot join 224.0.0.251 on lo: skipped\n");
            return 77;
        }
        atomic_store(&g_addrs, &l[v]);
        CHECK(g_snd.s != PLAT_BAD_SOCK || sender_open(&g_snd) == 0);
        static rec r;
        memset(&r, 0, sizeof r);
        const char *const svc[] = { "_sled_s1._udp" };
        snc_disc *d = disc_new(on_found, &r, 0, g_snd.port, svc, 1);
        CHECK(d && disc_add_sock(d, s, "vip", 1) == 0);
        lsock to = { s, 0 };
        uint8_t ip[4];
        CHECK(plat_udp_local4(s, ip, &to.port) == 0);
        CHECK(send_device(&to, "dev") == 0);
        uint64_t now = plat_mono_ms();
        for (uint64_t end = now + 300; now < end && !r.n; now = plat_mono_ms()) {
            disc_pump(d, now);
            usleep(5000);
        }
        CHECK(r.n == want[v]);
        disc_free(d);
    }
    return 0;
}

/* Whether another socket can bind s's port on ip with SO_REUSEADDR (and SO_REUSEPORT). */
static int port_shared(uint16_t port, const uint8_t ip[4], int reuseport)
{
    int one = 1, s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
    memcpy(&sa.sin_addr, ip, 4);
    int ok = s >= 0 && setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) == 0;
#ifdef SO_REUSEPORT
    if (reuseport) ok = ok && setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&one, sizeof one) == 0;
#else
    (void)reuseport;
#endif
    ok = ok && bind(s, (struct sockaddr *)&sa, sizeof sa) == 0;
    if (s >= 0) test_sock_close(s);
    return ok;
}

#ifdef _WIN32
/* Another socket may bind s's port on every address (whether Windows lets it, with exclusive
 * use on ip, the test does not say): a datagram to ip still reaches s alone. */
static int keeps_datagrams(plat_sock s, const uint8_t ip[4], uint16_t port)
{
    BOOL one = TRUE;
    static const uint8_t any[4] = { 0 };
    uint8_t b[16];
    int rd[2] = { 0, 0 };
    plat_sock other = plat_udp_open(), tx = plat_udp_open();
    CHECK(other != PLAT_BAD_SOCK && tx != PLAT_BAD_SOCK);
    CHECK(setsockopt((SOCKET)other, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) == 0);
    int bound = plat_udp_bind4(other, any, port) == 0;
    fprintf(stderr, "wildcard bind on the port: %s\n", bound ? "allowed" : "refused");
    CHECK(plat_udp_bind4(tx, ip, 0) == 0 && plat_udp_connect4(tx, ip, port) == 0);
    CHECK(plat_send(tx, "snc-wild", 8) == 8);
    int got = 0;
    for (uint64_t end = plat_mono_ms() + 2000; !got && plat_mono_ms() < end;)
        if (plat_poll(&s, 1, 50, rd) > 0) {
            long n = plat_recv(s, b, sizeof b);
            got = n == 8 && memcmp(b, "snc-wild", 8) == 0;
        }
    CHECK(got);
    if (bound) CHECK(plat_recv(other, b, sizeof b) == PLAT_NONE);
    plat_sock_close(other);
    plat_sock_close(tx);
    return 0;
}
#endif

/* The browse's sockets, one per interface, each have a port no other socket can bind: not
 * on any address, not on the interface's, with or without the options that share one. Its
 * socket on port 5353, where it has one, shares that port with SO_REUSEADDR. */
static int disc_ports_exclusive(void)
{
    static rec r;
    memset(&r, 0, sizeof r);
    const char *const svc[] = { "_sled_s1._udp" };
    snc_disc *d = disc_new(on_found, &r, 0, 5353, svc, 1);
    CHECK(d);
    if (disc_open_ifaces(d) == 0) {
        disc_free(d);
        return 77; /* no multicast interface here */
    }
    size_t nif;
    plat_iface *f = test_mdns_ifaces(&nif);
    CHECK(f);
    for (size_t i = 0; i < disc_nsocks(d); i++) {
        uint8_t ip[4], any[4] = { 0 };
        uint16_t port;
        CHECK(plat_udp_local4(disc_sock(d, i), ip, &port) == 0 && port != 0 && port != 5353);
        for (int rp = 0; rp < 2; rp++) {
#ifdef _WIN32
            CHECK(!port_shared(port, ip, rp)); /* bound to the interface's address */
            if (rp) CHECK(keeps_datagrams(disc_sock(d, i), ip, port) == 0);
#else
            CHECK(!port_shared(port, any, rp));
            for (size_t k = 0; k < nif; k++) CHECK(!port_shared(port, f[k].ip, rp));
#endif
        }
        plat_sock m = disc_member_sock(d, i);
        if (m != PLAT_BAD_SOCK) {
            uint8_t mip[4];
            CHECK(plat_udp_local4(m, mip, &port) == 0 && port == 5353);
            CHECK(port_shared(5353, any, 0)); /* POSIX only: Windows opens none */
        }
        (void)any;
    }
    free(f);
    disc_free(d);
    return 0;
}

typedef struct {
    snc_ctx     *c;
    const lsock *l;
    addr_list   *next;
} change_arg;

/* Wait until the browse has read n address lists, up to 2 s. */
static void wait_calls(int n)
{
    for (int i = 0; i < 400 && atomic_load(&g_addrs_calls) < n; i++) usleep(5000);
}

/* Wait until the browse has taken every datagram queued on l, up to 2 s. */
static void wait_read(const lsock *l)
{
    static char b[9000];
    for (int i = 0; i < 400 && recv((int)l->rx, b, sizeof b, MSG_PEEK) >= 0; i++) usleep(5000);
}

static void change_run(void *p)
{
    const change_arg *a = p;
    wait_calls(1);
    atomic_store(&g_addrs_fail, 1);
    snc_test_advance(a->c, 1000);
    wait_calls(2);
    (void)send_device(a->l, "unread"); /* the list cannot be read: the last one stands */
    wait_read(a->l);
    atomic_store(&g_addrs, a->next);
    atomic_store(&g_addrs_fail, 0);
    snc_test_advance(a->c, 1000);
    wait_calls(3);
    (void)send_device(a->l, "after");
}

/* An interface that takes another address during the browse: its answers count from then on. */
static int disc_addr_change(void)
{
    static addr_list off = { { OFF_LINK("testif", 0) }, 1 }, on_l = { { ON_LINK("testif", 0) }, 1 };
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    CHECK(g_snd.s != PLAT_BAD_SOCK || sender_open(&g_snd) == 0);
    atomic_store(&g_addrs, &off);
    atomic_store(&g_addrs_calls, 0);
    CHECK(send_device(&l, "before") == 0);
    plat_sock s[1] = { l.rx };
    const char *names[] = { "testif" };
    snc_test_discover_socks(c, s, names, 1, 0, g_snd.port);
    change_arg a = { c, &l, &on_l };
    plat_thread *t = plat_thread_start(change_run, &a);
    CHECK(t);
    static rec r;
    memset(&r, 0, sizeof r);
    int rc = snc_discover(c, 4000, on_found, &r); /* 2 s of it are the advances */
    plat_thread_join(t);
    CHECK(rc == SNC_OK);
    int calls = atomic_load(&g_addrs_calls);
    CHECK(calls >= 3 && calls <= 6); /* once a round: the first, two advances, 2 s */
    CHECK(r.n == 1 && find(&r, "after", "testif") == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

static void unread_run(void *p)
{
    const change_arg *a = p; /* l[0] is on the link, l[1] not */
    wait_calls(1);
    atomic_store(&g_addrs_fail, 1);
    snc_test_advance(a->c, 1000);
    (void)send_device(&a->l[1], "off");
    wait_calls(2);
    (void)send_device(&a->l[0], "kept");
}

/* A list that cannot be read again leaves the last one standing. */
static int disc_addr_unread(void)
{
    static addr_list two = { { ON_LINK("near0", 0), OFF_LINK("far0", 0) }, 2 };
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l[2];
    CHECK(c && lsock_open(&l[0]) == 0 && lsock_open(&l[1]) == 0);
    CHECK(g_snd.s != PLAT_BAD_SOCK || sender_open(&g_snd) == 0);
    atomic_store(&g_addrs, &two);
    atomic_store(&g_addrs_calls, 0);
    CHECK(send_device(&l[1], "off") == 0);
    plat_sock s[2] = { l[0].rx, l[1].rx };
    const char *names[] = { "near0", "far0" };
    snc_test_discover_socks(c, s, names, 2, 0, g_snd.port);
    change_arg a = { c, l, NULL };
    plat_thread *t = plat_thread_start(unread_run, &a);
    CHECK(t);
    static rec r;
    memset(&r, 0, sizeof r);
    int rc = snc_discover(c, 3000, on_found, &r); /* 1 s of it is the advance */
    plat_thread_join(t);
    CHECK(rc == SNC_OK);
    CHECK(atomic_load(&g_addrs_calls) >= 2);
    CHECK(r.n == 1 && find(&r, "kept", "near0") == 0);
    snc_ctx_free(c);
    plat_sock_close(l[0].rx);
    plat_sock_close(l[1].rx);
    return 0;
}

static int disc_real_iface_roundtrip(void)
{
    uint8_t ip[4];
    plat_ifaddr ri;
    if (test_routed_iface(ip, &ri) != 0) return 77; /* no routed interface here */
    if (!(ri.flags & PLAT_IF_UP) || !(ri.flags & PLAT_IF_MULTICAST) ||
        (ri.flags & (PLAT_IF_LOOPBACK | PLAT_IF_P2P)))
        return 77; /* the default route is not an mDNS interface (e.g. a VPN) */
    unsigned idx = ri.index;

    static responder r;
    memset(&r, 0, sizeof r);
    memcpy(r.local[0], ip, 4);
    r.nlocal = 1;
    size_t nha;
    plat_ifaddr *ha = test_host_addrs(&nha);
    if (!ha) return 77;
    for (size_t i = 0; i < nha && r.nlocal < 64; i++) {
        const uint8_t *a = ha[i].ip;
        if (a[0] == 127 || memcmp(a, ip, 4) == 0) continue;
        memcpy(r.local[r.nlocal++], a, 4);
    }
    free(ha);
    memcpy(r.ip, ip, 4);
    snprintf(r.inst, sizeof r.inst, "snc-e2e-%d", (int)getpid());

    size_t nif;
    plat_iface *f = test_mdns_ifaces(&nif);
    if (f) {
        for (size_t i = 16; i < nif; i++)
            if (f[i].index == idx) {
                free(f);
                fprintf(stderr, "routed interface beyond the browse's 16 sockets: skipped\n");
                return 77;
            }
        free(f);
    }

    r.s = socket(AF_INET, SOCK_DGRAM, 0);
    if (r.s < 0) return 77;
    int one = 1;
    struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = htons(5353) };
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    struct ip_mreq mq = { 0 };
    mq.imr_multiaddr.s_addr = htonl(0xE00000FBu);
    memcpy(&mq.imr_interface, ip, 4);
    if (setsockopt(r.s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) != 0 ||
        bind(r.s, (struct sockaddr *)&any, sizeof any) != 0) {
        fprintf(stderr, "port 5353 not bindable: skipped\n");
        test_sock_close(r.s);
        return 77;
    }
    if (setsockopt(r.s, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mq, sizeof mq) != 0) {
        fprintf(stderr, "cannot join 224.0.0.251 on the routed interface: skipped\n");
        test_sock_close(r.s);
        return 77;
    }
    test_sock_rcvtimeo(r.s, 100);

    plat_thread *t = plat_thread_start(responder_run, &r);
    CHECK(t);
    snc_ctx *c = snc_ctx_new(NULL);
    CHECK(c);
    static rec rr;
    memset(&rr, 0, sizeof rr);
    int rc = snc_discover(c, 1200, on_found, &rr); /* no snc_test_discover_socks: the real interfaces */
    atomic_store(&r.stop, 1);
    plat_thread_join(t);
    test_sock_close(r.s);
    snc_ctx_free(c);
    char want[16];
    snprintf(want, sizeof want, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    int hit = 0;
    for (int i = 0; i < rr.n; i++)
        if (strcmp(rr.f[i].instance, r.inst) == 0 && strcmp(rr.f[i].addr, want) == 0 &&
            rr.f[i].port == 9000 && idx != 0 && test_if_index(rr.f[i].ifname) == idx)
            hit = 1;
    CHECK(rc == SNC_OK);
    CHECK(atomic_load(&r.answered) > 0);
    CHECK(hit);
    return 0;
}

/* ---- issue 1: answers that come only by multicast ---------------------------- */
/* Linux only: the browse has a 5353 socket on POSIX alone (plat_win32.c), and the cases that
 * count what it sends need the wrapped sendto. */
#ifdef __linux__

/* A service type of this run's own, "_snce2e<n>._udp", which nothing else on the link browses,
 * with ".local" and in wire form. */
static void uniq_type(char svc[48], char svc_local[56], uint8_t qname[64], size_t *qlen)
{
    int ll = snprintf(svc, 48, "_snce2e%d", (int)(getpid() % 100000));
    static const char tail[] = "\4_udp\5local";
    qname[0] = (uint8_t)ll;
    memcpy(qname + 1, svc, (size_t)ll);
    memcpy(qname + 1 + ll, tail, sizeof tail); /* with the root's 0 */
    *qlen = 1 + (size_t)ll + sizeof tail;
    snprintf(svc + ll, 48 - (size_t)ll, "._udp");
    snprintf(svc_local, 56, "%s.local", svc);
}

/* A same-host mDNS peer on UDP 5353, joined to 224.0.0.251 on the routed interface, that
 * hears only queries from this host for a service type of its own (svc), which nothing else
 * on the link browses. As a responder it answers those from port 5353 by multicast to the group,
 * as the ESP-IDF responder does, and no other: its unicast answers to a query's own port are
 * what a default-deny host firewall drops. As a listener it counts those that came from port
 * 5353 with the unicast-response bit clear. */
typedef struct {
    int        s;
    uint8_t    ip[4];
    char       inst[64];
    int        answer;
    char       svc[48];   /* "_snce2e<n>._udp", browsed for */
    char       svc_local[56];
    uint8_t    qname[64]; /* the wire form of svc_local */
    size_t     qlen;
    atomic_int stop, answered, from5353_qm;
    uint8_t    local[64][4];
    int        nlocal;
} mcast_peer;

static void mcast_peer_run(void *p)
{
    mcast_peer *r = p;
    static uint8_t b[9000];
    struct sockaddr_in group = { .sin_family = AF_INET, .sin_port = htons(5353) };
    group.sin_addr.s_addr = htonl(0xE00000FBu);
    while (!atomic_load(&r->stop)) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        long n = recvfrom(r->s, (char *)b, sizeof b, 0, (struct sockaddr *)&from, &fl);
        if (n < 12 || (b[2] & 0x80)) continue; /* timeout, or a response */
        int mine = 0;
        for (int i = 0; i < r->nlocal; i++) mine |= memcmp(&from.sin_addr, r->local[i], 4) == 0;
        if (!mine) continue; /* never answer another host */
        if ((size_t)n < 12 + r->qlen + 4 || memcmp(b + 12, r->qname, r->qlen) != 0) continue;
        if (ntohs(from.sin_port) != 5353) continue; /* answered by unicast, dropped on the way */
        if (memcmp(&from.sin_addr, r->ip, 4) == 0 && !(b[12 + r->qlen + 2] & 0x80)) /* the routed one */
            atomic_fetch_add(&r->from5353_qm, 1);
        if (!r->answer) continue;
        const char *txt[] = { "type=s1", NULL };
        pkt q;
        pkt_init(&q);
        add_device(&q, r->svc_local, r->inst, 9000, "snc-e2e.local", r->ip, txt);
        pkt_done(&q);
        (void)sendto(r->s, (const char *)q.b, (int)q.n, 0, (struct sockaddr *)&group, sizeof group);
        atomic_fetch_add(&r->answered, 1);
    }
}

/* The peer, on the routed interface; 77 when this host has none to test on. */
static int mcast_peer_open(mcast_peer *r, unsigned *idx)
{
    plat_ifaddr ri;
    uint8_t ip[4];
    if (test_routed_iface(ip, &ri) != 0) return 77;
    if (!(ri.flags & PLAT_IF_UP) || !(ri.flags & PLAT_IF_MULTICAST) ||
        (ri.flags & (PLAT_IF_LOOPBACK | PLAT_IF_P2P)))
        return 77;
    *idx = ri.index;
    memcpy(r->ip, ip, 4);
    memcpy(r->local[0], ip, 4);
    r->nlocal = 1;
    size_t nha;
    plat_ifaddr *ha = test_host_addrs(&nha);
    if (!ha) return 77;
    for (size_t i = 0; i < nha && r->nlocal < 64; i++) {
        const uint8_t *a = ha[i].ip;
        if (a[0] == 127 || memcmp(a, ip, 4) == 0) continue;
        memcpy(r->local[r->nlocal++], a, 4);
    }
    free(ha);
    size_t nif;
    plat_iface *f = test_mdns_ifaces(&nif);
    if (f) {
        for (size_t i = 16; i < nif; i++)
            if (f[i].index == *idx) {
                free(f);
                return 77; /* beyond the browse's 16 sockets */
            }
        free(f);
    }
    uniq_type(r->svc, r->svc_local, r->qname, &r->qlen);
    r->s = socket(AF_INET, SOCK_DGRAM, 0);
    if (r->s < 0) return 77;
    int one = 1;
    unsigned char loop = 1, ttl = 1;
    struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = htons(5353) };
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    struct ip_mreq mq = { 0 };
    mq.imr_multiaddr.s_addr = htonl(0xE00000FBu);
    memcpy(&mq.imr_interface, ip, 4);
    if (setsockopt(r->s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) != 0 ||
        bind(r->s, (struct sockaddr *)&any, sizeof any) != 0 ||
        setsockopt(r->s, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mq, sizeof mq) != 0 ||
        setsockopt(r->s, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&mq.imr_interface,
                   sizeof mq.imr_interface) != 0 ||
        setsockopt(r->s, IPPROTO_IP, IP_MULTICAST_LOOP, (const char *)&loop, sizeof loop) != 0 ||
        setsockopt(r->s, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&ttl, sizeof ttl) != 0) {
        fprintf(stderr, "port 5353 or 224.0.0.251 not usable on the routed interface: skipped\n");
        test_sock_close(r->s);
        return 77;
    }
    test_sock_rcvtimeo(r->s, 100);
    return 0;
}

/* Claim 1: a device whose answers reach this host only by multicast to 224.0.0.251:5353
 * is found. */
static int issue1_multicast_only_answer(void)
{
    static mcast_peer r;
    memset(&r, 0, sizeof r);
    unsigned idx = 0;
    int rc = mcast_peer_open(&r, &idx);
    if (rc) return rc;
    r.answer = 1;
    snprintf(r.inst, sizeof r.inst, "snc-mc-%d", (int)getpid());
    plat_thread *t = plat_thread_start(mcast_peer_run, &r);
    CHECK(t);
    snc_ctx *c = snc_ctx_new(NULL);
    CHECK(c);
    static rec rr;
    memset(&rr, 0, sizeof rr);
    const char *const types[] = { r.svc };
    rc = snc_discover_services(c, types, 1, 1200, on_found, &rr);
    atomic_store(&r.stop, 1);
    plat_thread_join(t);
    test_sock_close(r.s);
    snc_ctx_free(c);
    char want[16];
    snprintf(want, sizeof want, "%u.%u.%u.%u", r.ip[0], r.ip[1], r.ip[2], r.ip[3]);
    int hit = 0;
    for (int i = 0; i < rr.n; i++)
        if (strcmp(rr.f[i].instance, r.inst) == 0 && strcmp(rr.f[i].addr, want) == 0 &&
            rr.f[i].port == 9000 && idx != 0 && test_if_index(rr.f[i].ifname) == idx)
            hit = 1;
    CHECK(rc == SNC_OK);
    CHECK(hit); /* issue 1: no answer reached the browse */
    CHECK(atomic_load(&r.answered) > 0);
    return 0;
}

/* Claim 2: the browse also asks from port 5353, with the unicast-response bit clear. */
static int issue1_queries_from_5353(void)
{
    static mcast_peer r;
    memset(&r, 0, sizeof r);
    unsigned idx = 0;
    int rc = mcast_peer_open(&r, &idx);
    if (rc) return rc;
    plat_thread *t = plat_thread_start(mcast_peer_run, &r);
    CHECK(t);
    snc_ctx *c = snc_ctx_new(NULL);
    CHECK(c);
    static rec rr;
    memset(&rr, 0, sizeof rr);
    const char *const types[] = { r.svc };
    rc = snc_discover_services(c, types, 1, 1200, on_found, &rr);
    atomic_store(&r.stop, 1);
    plat_thread_join(t);
    test_sock_close(r.s);
    snc_ctx_free(c);
    CHECK(rc == SNC_OK);
    CHECK(atomic_load(&r.from5353_qm)); /* issue 1: no question came from port 5353 */
    return 0;
}

/* Guard: another program's socket on 0.0.0.0:5353 (SO_REUSEADDR, as Avahi binds) keeps the
 * unicast sent to this host's port 5353 while a browse is open: on Linux the last socket bound
 * on such a shared port would take all of it. */
static int issue1_unicast_5353_untouched(void)
{
    uint8_t ip[4];
    plat_ifaddr ri;
    if (test_routed_iface(ip, &ri) != 0) return 77;
    int one = 1, other = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = htons(5353) };
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    if (other < 0 || setsockopt(other, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
        bind(other, (struct sockaddr *)&any, sizeof any) != 0) {
        if (other >= 0) test_sock_close(other);
        return 77; /* 5353 not shareable here */
    }
    test_sock_rcvtimeo(other, 500);
    static rec rr;
    memset(&rr, 0, sizeof rr);
    const char *const svc[] = { "_sled_s1._udp" };
    snc_disc *d = disc_new(on_found, &rr, 0, 5353, svc, 1);
    CHECK(d && disc_open_ifaces(d) > 0);
    size_t nm = 0;
    for (size_t i = 0; i < disc_nsocks(d); i++) nm += disc_member_sock(d, i) != PLAT_BAD_SOCK;
    if (nm == 0) {
        disc_free(d);
        test_sock_close(other);
        return 77; /* no 5353 socket of the browse's here */
    }
    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(5353) };
    memcpy(&to.sin_addr, ip, 4);
    CHECK(tx >= 0 && sendto(tx, "snc-uni", 7, 0, (struct sockaddr *)&to, sizeof to) == 7);
    char b[16];
    long n;
    do
        n = recv(other, b, sizeof b, 0);
    while (n >= 0 && !(n == 7 && memcmp(b, "snc-uni", 7) == 0)); /* other mDNS traffic */
    disc_free(d);
    test_sock_close(tx);
    test_sock_close(other);
    CHECK(n == 7); /* the browse's 5353 socket took it */
    return 0;
}

#endif /* __linux__ */

/* ---- flood bounds ----------------------------------------------------------- */

#define DISC_FOLLOWUP_MAX (DISC_NEW_MAX + DISC_ROTATE_MAX) /* the budgets: src/disc.h */
/* The tests below bound the work relative to these budgets, so they would pass with any
 * value. Pin the values include/shieldnet_client.h and CHANGELOG.md document: changing a
 * budget must change the docs and these lines with it. */
_Static_assert(DISC_REC_BUDGET == 4096, "documented: about 2048 records per pass");
_Static_assert(DISC_NEW_MAX == 32, "documented: 32 follow-ups for names just seen");
_Static_assert(DISC_ROTATE_MAX == 32, "documented: 32 follow-ups re-asking");
_Static_assert(DISC_EVICT_PROBES == 8, "documented: 8 hosts probed");
_Static_assert(DISC_CMP_BUDGET == 8192, "documented: 8192 comparisons per pass");
_Static_assert(DISC_CMP_HARD == 16384, "documented: 16384 comparisons drop the datagram");

/* n forged PTRs in one datagram, as a responder compresses them: the first names the
 * service in full, every other name and target points back at it. */
static void ptr_flood_pkt(pkt *p, int base, int n)
{
    pkt_init(p);
    size_t o_svc = p->n;
    put_name(p, S1);
    for (int i = 0; i < n; i++) {
        if (i) put_ptr16(p, o_svc);
        size_t st = rr_hdr(p, 12);
        char lab[16];
        int l = snprintf(lab, sizeof lab, "f%06d", base + i);
        p->b[p->n++] = (uint8_t)l;
        memcpy(p->b + p->n, lab, (size_t)l);
        p->n += (size_t)l;
        put_ptr16(p, o_svc);
        rr_end(p, st);
    }
}

/* 3200 forged PTRs in 8 datagrams, then a real device: follow-up queries stay within each
 * round's budget, one pass stops reading once it has visited its record budget, and the
 * datagrams it leaves are read later, not lost. */
static int disc_flood_bounded(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    static pkt p;
    for (int k = 0; k < 8; k++) {
        ptr_flood_pkt(&p, k * 400, 400);
        CHECK(p.n <= 9000);
        CHECK(send_pkt(&l, &p) == 0);
    }
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    pkt_init(&p);
    add_device(&p, S1, "real", 9000, "real.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse_q(c, &l, names, 1, &r, 1) == 0);
    disc_stats ds;
    snc_test_disc_stats(c, &ds);
    fprintf(stderr, "flood: rounds=%u queries=%u followups=%u max_pump_records=%u name_compares=%u\n",
            ds.rounds, ds.queries, ds.followups, ds.max_pump_records, ds.name_compares);
    CHECK(ds.rounds >= 1);
    CHECK(ds.followups > 0 && ds.followups <= ds.rounds * DISC_FOLLOWUP_MAX);
    CHECK(ds.queries <= ds.rounds * (1 + DISC_FOLLOWUP_MAX)); /* one PTR datagram a round, one socket */
    CHECK(ds.max_pump_records > 0 && ds.max_pump_records <= DISC_REC_BUDGET + 2 * 400);
    CHECK(ds.name_compares < 3200); /* not one full comparison per forged record */
    CHECK(r.n == 1 && find(&r, "real", NULL) == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* A flood on one interface does not hold back another: every pass the record budget runs
 * out on the flooded socket, and the next pass starts with the other one, so its device is
 * reported before the flood is drained. */
static int disc_flood_other_iface(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l[2];
    CHECK(c && lsock_open(&l[0]) == 0 && lsock_open(&l[1]) == 0);
    static pkt p;
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    for (int k = 0; k < 8; k++) {
        ptr_flood_pkt(&p, k * 400, 400);
        CHECK(send_pkt(&l[0], &p) == 0);
    }
    pkt_init(&p);
    add_device(&p, S1, "after-flood", 9000, "a.local", ip, txt);
    CHECK(send_pkt(&l[0], &p) == 0);
    pkt_init(&p);
    add_device(&p, S1, "other-if", 9000, "b.local", ip, txt);
    CHECK(send_pkt(&l[1], &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "eth0", "wlan0" };
    CHECK(browse(c, l, names, 2, &r) == 0);
    CHECK(r.n == 2);
    CHECK(strcmp(r.f[0].instance, "other-if") == 0 && strcmp(r.f[0].ifname, "wlan0") == 0);
    CHECK(strcmp(r.f[1].instance, "after-flood") == 0);
    snc_ctx_free(c);
    plat_sock_close(l[0].rx);
    plat_sock_close(l[1].rx);
    return 0;
}

typedef struct {
    snc_ctx     *c;
    const lsock *l;
} burst_arg;

/* Drives the browse's clock: round 2 is due before the 40 new names are sent, so whichever
 * pass reads them has started round 2 first; then round 3. The only wall-clock assumption
 * is that round 1 (which reads the queued flood) runs within the first 200 ms. */
static void burst_run(void *p)
{
    const burst_arg *b = p;
    usleep(200 * 1000);
    snc_test_advance(b->c, 1000);
    static pkt q;
    ptr_flood_pkt(&q, 900000, 40);
    (void)send_pkt(b->l, &q);
    usleep(200 * 1000);
    snc_test_advance(b->c, 1000);
}

/* 512 entries that never finish: each round re-asks ROTATE_MAX of them, no more and no less,
 * and names that turn up in a later round still get follow-ups of their own. Three rounds
 * in about 0.4 s of wall time: burst_run advances the context clock. */
static int disc_followup_shares(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    static pkt p;
    for (int k = 0; k < 2; k++) {
        ptr_flood_pkt(&p, k * 400, 400);
        CHECK(send_pkt(&l, &p) == 0);
    }
    plat_sock s[1] = { l.rx };
    const char *names[] = { "testif" };
    CHECK(g_snd.s != PLAT_BAD_SOCK || sender_open(&g_snd) == 0);
    snc_test_discover_socks(c, s, names, 1, 1, g_snd.port);
    burst_arg b = { c, &l };
    plat_thread *t = plat_thread_start(burst_run, &b);
    CHECK(t);
    static rec r;
    memset(&r, 0, sizeof r);
    int rc = snc_discover(c, 2300, on_found, &r);
    plat_thread_join(t);
    CHECK(rc == SNC_OK);
    disc_stats ds;
    snc_test_disc_stats(c, &ds);
    fprintf(stderr, "shares: rounds=%u followups=%u rotated=%u\n", ds.rounds, ds.followups,
            ds.rotated);
    CHECK(ds.rounds == 3);
    CHECK(ds.rotated >= (ds.rounds - 1) * DISC_ROTATE_MAX); /* every round after the first re-asks */
    CHECK(ds.rotated <= ds.rounds * DISC_ROTATE_MAX);
    unsigned fresh = ds.followups - ds.rotated; /* for names just seen */
    CHECK(fresh <= ds.rounds * DISC_NEW_MAX);
    CHECK(fresh > DISC_NEW_MAX); /* the burst got some, in a later round than the flood */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* A full host table where most hosts are still wanted: each A record looks at no more than
 * EVICT_PROBES hosts for one to drop. */
static int disc_host_eviction_bounded(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    static pkt p;
    const uint8_t ip[4] = { 10, 9, 9, 9 };
    char fqn[96], host[96];
    int arecs = 0;
    for (int k = 0; k < 16; k++) { /* 512 entries with an SRV and no TXT: never finished */
        pkt_init(&p);
        for (int i = 0; i < 32; i++) {
            snprintf(fqn, sizeof fqn, "e%04d._sled_s1._udp.local", k * 32 + i);
            snprintf(host, sizeof host, "h%04d.local", k * 32 + i);
            add_ptr(&p, S1, fqn);
            add_srv(&p, fqn, 9000, host);
        }
        CHECK(send_pkt(&l, &p) == 0);
    }
    for (int k = 0; k < 16; k++) { /* their 512 hosts fill the host table */
        pkt_init(&p);
        for (int i = 0; i < 32; i++, arecs++) {
            snprintf(host, sizeof host, "h%04d.local", k * 32 + i);
            add_a(&p, host, ip);
        }
        CHECK(send_pkt(&l, &p) == 0);
    }
    for (int k = 0; k < 8; k++) { /* 256 entries move to new hosts, last first */
        pkt_init(&p);
        for (int i = 0; i < 32; i++, arecs++) {
            int n = 511 - (k * 32 + i);
            snprintf(fqn, sizeof fqn, "e%04d._sled_s1._udp.local", n);
            snprintf(host, sizeof host, "g%04d.local", n);
            add_srv(&p, fqn, 9000, host);
            add_a(&p, host, ip);
        }
        CHECK(send_pkt(&l, &p) == 0);
    }
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    disc_stats ds;
    snc_test_disc_stats(c, &ds);
    fprintf(stderr, "evict: wanted_calls=%u name_compares=%u a_records=%d\n", ds.wanted_calls,
            ds.name_compares, arecs);
    CHECK(ds.wanted_calls >= (unsigned)arecs);
    CHECK(ds.wanted_calls <= (unsigned)arecs * (1 + DISC_EVICT_PROBES));
    CHECK(ds.name_compares <= 8 * (unsigned)arecs); /* names are told apart by hash first */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* 512 entries, 55 to a datagram; entry j's SRV target is the label target(j) followed by
 * tail (written once per datagram, then pointed at). */
typedef void (*target_fn)(char *label, size_t cap, unsigned j);

static int srv_entries(const lsock *l, target_fn target, const char *tail)
{
    static pkt p;
    char fqn[96], lab[64];
    unsigned e = 0;
    while (e < 512) {
        pkt_init(&p);
        size_t o_tail = 0;
        for (int i = 0; i < 55 && e < 512; i++, e++) {
            snprintf(fqn, sizeof fqn, "e%04u._sled_s1._udp.local", e);
            add_ptr(&p, S1, fqn);
            size_t st = rr_begin(&p, fqn, 33);
            put16(&p, 0);
            put16(&p, 0);
            put16(&p, 9000);
            target(lab, sizeof lab, e);
            size_t ll = strlen(lab);
            p.b[p.n++] = (uint8_t)ll;
            memcpy(p.b + p.n, lab, ll);
            p.n += ll;
            if (!o_tail) {
                o_tail = p.n;
                put_name(&p, tail);
            } else {
                put_ptr16(&p, o_tail);
            }
            rr_end(&p, st);
        }
        if (p.n > 9000 || send_pkt(l, &p) != 0) return 1;
    }
    return 0;
}

/* n_dgram datagrams of 540 A records for one name. */
static int a_flood(const lsock *l, const char *name, int n_dgram)
{
    static pkt p;
    const uint8_t ip[4] = { 10, 9, 9, 9 };
    for (int k = 0; k < n_dgram; k++) {
        pkt_init(&p);
        size_t o_name = p.n;
        for (int i = 0; i < 540; i++) {
            if (i) put_ptr16(&p, o_name); else put_name(&p, name);
            size_t st = rr_hdr(&p, 1);
            memcpy(p.b + p.n, ip, 4);
            p.n += 4;
            rr_end(&p, st);
        }
        if (p.n > 9000 || send_pkt(l, &p) != 0) return 1;
    }
    return 0;
}

#define LONG_TAIL                                                                              \
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx."                            \
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx."                            \
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.local"

static void same_target(char *lab, size_t cap, unsigned j)
{
    (void)j;
    snprintf(lab, cap, "t");
}

/* 512 entries whose SRVs name one long host, then 2160 A records for it: only the first
 * (the host is new) looks through the entries for ones to complete. */
static int disc_shared_target_bounded(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    CHECK(srv_entries(&l, same_target, LONG_TAIL) == 0);
    CHECK(a_flood(&l, "t." LONG_TAIL, 4) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    disc_stats ds;
    snc_test_disc_stats(c, &ds);
    fprintf(stderr, "shared: name_compares=%u max_pump_compares=%u wanted_calls=%u\n",
            ds.name_compares, ds.max_pump_compares, ds.wanted_calls);
    CHECK(ds.name_compares <= 4 * 2160);
    CHECK(ds.wanted_calls >= 2160); /* every A record was read */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* Nine pairs of blocks with equal FNV-1a state: any choice of one block from each pair gives
 * the same hash, so the 512 names below all collide (an attacker can compute these). */
static const char *const k_coll[9][2] = {
    { "30s95", "4uoks" }, { "umqjc", "gyop9" }, { "ljg4d", "ohe0s" },
    { "510e5", "n3ekw" }, { "bc176", "w8ztx" }, { "6vcos", "d8spr" },
    { "9p80b", "dfzxg" }, { "rb5a5", "o5l8k" }, { "gatyf", "04nz1" },
};

static void coll_target(char *lab, size_t cap, unsigned j)
{
    size_t n = 0;
    for (int i = 0; i < 9 && n < cap; i++)
        n += (size_t)snprintf(lab + n, cap - n, "%s", k_coll[i][(j >> i) & 1]);
}

/* 512 entries whose hosts all hash alike, then 1080 A records for the last one's host: each
 * costs ~512 full comparisons. A pass stops at CMP_HARD inside a datagram and reads no more
 * datagrams past CMP_BUDGET; the real device queued after the flood is still reported. */
static int disc_collision_bounded(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    CHECK(srv_entries(&l, coll_target, LONG_TAIL) == 0);
    char lab[64], host[300];
    coll_target(lab, sizeof lab, 511);
    snprintf(host, sizeof host, "%s.%s", lab, LONG_TAIL);
    CHECK(a_flood(&l, host, 2) == 0);
    static pkt p;
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    pkt_init(&p);
    add_device(&p, S1, "real", 9000, "real.local", ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    disc_stats ds;
    snc_test_disc_stats(c, &ds);
    fprintf(stderr, "collision: name_compares=%u max_pump_compares=%u\n", ds.name_compares,
            ds.max_pump_compares);
    CHECK(ds.max_pump_compares >= DISC_CMP_BUDGET); /* the flood did reach the budget */
    CHECK(ds.max_pump_compares <= DISC_CMP_HARD + 3 * 512);
    CHECK(r.n == 1 && find(&r, "real", NULL) == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* An SRV target that extracts as "" (its first label is one NUL byte) or as "." (a label
 * holding '.' and NUL): no query with an empty name goes out. Neither is reported: no A
 * record is sent here (an A record for the root name would complete one with an empty host). */
static int disc_empty_srv_target(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    pkt p;
    pkt_init(&p);
    const char *fqn[2] = { "nul._sled_s1._udp.local", "dot._sled_s1._udp.local" };
    const char *txt[] = { "type=s1", NULL };
    for (int i = 0; i < 2; i++) {
        add_ptr(&p, S1, fqn[i]);
        size_t st = rr_begin(&p, fqn[i], 33);
        put16(&p, 0);
        put16(&p, 0);
        put16(&p, 9000);
        if (i == 0) {
            p.b[p.n++] = 1; /* a one-byte label holding 0x00 */
            p.b[p.n++] = 0;
        } else {
            p.b[p.n++] = 2; /* a two-byte label holding '.' and 0x00 */
            p.b[p.n++] = '.';
            p.b[p.n++] = 0;
        }
        put_name(&p, "local");
        rr_end(&p, st);
        add_txt(&p, fqn[i], txt);
    }
    CHECK(send_pkt(&l, &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse_q(c, &l, names, 1, &r, 1) == 0);
    disc_stats ds;
    snc_test_disc_stats(c, &ds);
    fprintf(stderr, "empty_srv: queries=%u empty_names=%u\n", ds.queries, ds.empty_names);
    CHECK(ds.queries > 0);
    CHECK(ds.empty_names == 0);
    CHECK(r.n == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* n entries named <pfx><i> with SRV targets <hpfx><i>.local and those hosts' A records, 32 to a
 * datagram. No TXT: the entries never finish, so their hosts stay wanted. */
static int srv_and_a(const lsock *l, const char *pfx, const char *hpfx, int n)
{
    static pkt p;
    const uint8_t ip[4] = { 10, 8, 8, 8 };
    char fqn[96], host[96];
    for (int k = 0; k < n; k += 32) {
        pkt_init(&p);
        for (int i = k; i < n && i < k + 32; i++) {
            snprintf(fqn, sizeof fqn, "%s%04d._sled_s1._udp.local", pfx, i);
            snprintf(host, sizeof host, "%s%04d.local", hpfx, i);
            add_ptr(&p, S1, fqn);
            add_srv(&p, fqn, 9000, host);
            add_a(&p, host, ip);
        }
        if (send_pkt(l, &p) != 0) return 1;
    }
    return 0;
}

/* A full host table still admits a new device's host, and only by dropping a host nobody
 * needs. Slots 0-127 and 384-511 hold hosts that unfinished entries need; 128-383 hold
 * hosts nobody needs any more (their entries' SRV moved on). Each refused A record moves
 * the eviction probe 8 slots on, so the device's 17th A record reaches slot 128 and takes
 * it. Entry w0000's TXT comes last: it completes only if its host (slot 0) was kept. */
static int disc_host_table_admits(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    CHECK(srv_and_a(&l, "w", "wh", 128) == 0); /* slots 0-127, wanted */
    CHECK(srv_and_a(&l, "u", "uh", 128) == 0); /* slots 128-255 */
    CHECK(srv_and_a(&l, "u", "vh", 128) == 0); /* 256-383: uh is no longer wanted */
    CHECK(srv_and_a(&l, "u", "xh", 128) == 0); /* 384-511: vh is no longer wanted; full */
    static pkt p;
    const char *txt[] = { "type=s1", NULL };
    const uint8_t ip[4] = { 10, 7, 7, 7 };
    pkt_init(&p);
    add_ptr(&p, S1, "realdev._sled_s1._udp.local");
    add_srv(&p, "realdev._sled_s1._udp.local", 9000, "realhost.local");
    add_txt(&p, "realdev._sled_s1._udp.local", txt);
    CHECK(send_pkt(&l, &p) == 0);
    for (int k = 0; k < 17; k++) {
        pkt_init(&p);
        add_a(&p, "realhost.local", ip);
        CHECK(send_pkt(&l, &p) == 0);
    }
    pkt_init(&p);
    add_txt(&p, "w0000._sled_s1._udp.local", txt);
    CHECK(send_pkt(&l, &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, &r) == 0);
    int i = find(&r, "realdev", NULL);
    CHECK(i >= 0 && strcmp(r.f[i].addr, "10.7.7.7") == 0);
    CHECK(find(&r, "w0000", NULL) >= 0); /* a needed host was not the one dropped */
    CHECK(r.n == 2);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

typedef struct {
    int        s;
    const lsock *l;
    atomic_int stop, answered;
} ask_responder;

static int has_bytes(const uint8_t *b, long n, const char *s, size_t sl)
{
    for (long i = 0; i + (long)sl <= n; i++)
        if (memcmp(b + i, s, sl) == 0) return 1;
    return 0;
}

#ifdef __linux__
/* Every sendto of this program goes through here (-Wl,--wrap=sendto): the datagrams that ask
 * for the A record of realhost.local are counted, and sent as they are. */
static atomic_int a_queries;
static atomic_int g_sent_on; /* the socket the last one went to */
#define SENDS_MAX 256
static struct {
    int s;
    uint8_t b[512];
    size_t n;
} g_sends[SENDS_MAX]; /* the first SENDS_MAX datagrams, each cut to 512 octets */
static atomic_int g_nsends;
/* Held while a datagram is recorded: the browse's I/O thread and a responder thread send at
 * once, and both would fill the same g_sends slot. */
static atomic_flag g_sends_lock = ATOMIC_FLAG_INIT;
/* Datagrams carrying the wire name g_cname: from socket g_csock, or when that is -1 from any
 * socket bound to port 5353. */
static uint8_t    g_cname[64];
static size_t     g_cname_n;
static atomic_int g_csock = -1, g_counted;

ssize_t __real_sendto(int s, const void *b, size_t n, int flags, const struct sockaddr *to,
                      socklen_t tl);
ssize_t __wrap_sendto(int s, const void *b, size_t n, int flags, const struct sockaddr *to,
                      socklen_t tl);
ssize_t __wrap_sendto(int s, const void *b, size_t n, int flags, const struct sockaddr *to,
                      socklen_t tl)
{
    static const char want[] = "\x08realhost\x05local\x00\x00\x01"; /* the name, then type A */
    if (has_bytes(b, (long)n, want, sizeof want - 1)) atomic_fetch_add(&a_queries, 1);
    if (g_cname_n && has_bytes(b, (long)n, (const char *)g_cname, g_cname_n)) {
        int cs = atomic_load(&g_csock);
        struct sockaddr_in la;
        socklen_t ll = sizeof la;
        if (cs >= 0 ? s == cs
                    : getsockname(s, (struct sockaddr *)&la, &ll) == 0 && ntohs(la.sin_port) == 5353)
            atomic_fetch_add(&g_counted, 1);
    }
    atomic_store(&g_sent_on, s);
    while (atomic_flag_test_and_set(&g_sends_lock)) {
    }
    int k = atomic_load(&g_nsends);
    if (k < SENDS_MAX) {
        g_sends[k].s = s;
        g_sends[k].n = n < sizeof g_sends[k].b ? n : sizeof g_sends[k].b;
        memcpy(g_sends[k].b, b, g_sends[k].n);
        atomic_store(&g_nsends, k + 1);
    }
    atomic_flag_clear(&g_sends_lock);
    return __real_sendto(s, b, n, flags, to, tl);
}

/* An entry that has its SRV and TXT but no address makes the browse ask for the address of
 * the SRV's target. */
static int disc_asks_for_missing_address(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    static pkt p;
    const char *txt[] = { "type=s1", NULL };
    pkt_init(&p);
    add_ptr(&p, S1, "lonedev._sled_s1._udp.local");
    add_srv(&p, "lonedev._sled_s1._udp.local", 9000, "realhost.local");
    add_txt(&p, "lonedev._sled_s1._udp.local", txt);
    CHECK(send_pkt(&l, &p) == 0);
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    atomic_store(&a_queries, 0);
    CHECK(browse_q(c, &l, names, 1, &r, 1) == 0);
    CHECK(atomic_load(&a_queries) >= 1);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}
#endif

/* The instance of disc_reask_rotates: its own per process, because every browse on this host
 * answers the queries of the others. Formatted once, before any thread starts. */
static char g_rinst[32];     /* realdev-<pid in hex> */
static char g_rfqn[128];     /* the instance's name under _sled_s1._udp.local */
static char g_rlabel[32];    /* the instance's first label as it is on the wire */
static size_t g_rlabel_n;

/* Answers, through g_snd, any mDNS query that names the case's instance with the device's
 * SRV, TXT and A records (no PTR: the browse already has it). */
static void ask_run(void *p)
{
    ask_responder *a = p;
    static uint8_t b[9000];
    while (!atomic_load(&a->stop)) {
        long n = recv(a->s, (char *)b, sizeof b, 0);
        if (n < 12 || (b[2] & 0x80)) continue; /* timeout, or a response */
        if (!has_bytes(b, n, g_rlabel, g_rlabel_n)) continue;
        const char *txt[] = { "type=s1", NULL };
        const uint8_t ip[4] = { 10, 6, 6, 6 };
        static pkt q;
        pkt_init(&q);
        add_srv(&q, g_rfqn, 9000, "realhost.local");
        add_txt(&q, g_rfqn, txt);
        add_a(&q, "realhost.local", ip);
        (void)send_pkt(a->l, &q);
        atomic_fetch_add(&a->answered, 1);
    }
}

/* Does a datagram sent to 224.0.0.251:5353 from 127.0.0.1 (as the browse's loopback
 * sockets send their queries) reach s within 500 ms? */
static int lo_multicast_works(int s)
{
    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    if (tx < 0) return 0;
    struct sockaddr_in lo = { .sin_family = AF_INET };
    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    struct sockaddr_in grp = { .sin_family = AF_INET, .sin_port = htons(5353) };
    grp.sin_addr.s_addr = htonl(0xE00000FBu);
    static const char probe[] = "snc-lo-multicast-probe";
    int ok = bind(tx, (struct sockaddr *)&lo, sizeof lo) == 0 &&
             setsockopt(tx, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&lo.sin_addr, sizeof lo.sin_addr) == 0 &&
             sendto(tx, probe, sizeof probe, 0, (struct sockaddr *)&grp, sizeof grp) == (long)sizeof probe;
    int seen = 0;
    uint8_t b[64];
    for (uint64_t end = plat_mono_ms() + 500; ok && !seen && plat_mono_ms() < end;) {
        long n = recv(s, (char *)b, sizeof b, 0); /* SO_RCVTIMEO bounds each wait */
        seen = n == (long)sizeof probe && memcmp(b, probe, sizeof probe) == 0;
    }
    test_sock_close(tx);
    return seen;
}

typedef struct {
    rec        r;
    atomic_int seen; /* the case's instance was reported */
} note_rec;

static void on_found_note(void *ud, const snc_found *f)
{
    note_rec *n = ud;
    on_found(&n->r, f);
    if (strcmp(f->instance, g_rinst) == 0) atomic_store(&n->seen, 1);
}

#define REASK_ROUNDS 40

typedef struct {
    snc_ctx  *c;
    note_rec *n;
} adv_arg;

/* One browse round per step of the context clock, until the device is reported; then the
 * rest of the browse's time at once, so the test ends as soon as it has its answer. */
static void adv_run(void *p)
{
    const adv_arg *a = p;
    for (int k = 0; k < REASK_ROUNDS; k++) {
        if (atomic_load(&a->n->seen)) {
            snc_test_advance(a->c, (uint32_t)(REASK_ROUNDS - k) * 1000);
            return;
        }
        usleep(40 * 1000);
        snc_test_advance(a->c, 1000);
    }
}

/* A device that answers only the PTR is completed by the rounds' re-asking: 319 unfinished
 * names come first, so the names-just-seen budget never reaches it (slot 319) and only the
 * rotation through the entry table does, 32 entries a round from where the last round
 * stopped: in the tenth round. A rotation that skips entries never gets there. */
static int disc_reask_rotates(void)
{
    snprintf(g_rinst, sizeof g_rinst, "realdev-%08x", (unsigned)getpid());
    snprintf(g_rfqn, sizeof g_rfqn, "%s.%s", g_rinst, S1);
    g_rlabel[0] = (char)strlen(g_rinst);
    memcpy(g_rlabel + 1, g_rinst, strlen(g_rinst));
    g_rlabel_n = strlen(g_rinst) + 1;
    ask_responder a = { .s = -1 };
    a.s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(a.s >= 0);
    int one = 1;
    struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = htons(5353) };
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    struct ip_mreq mq = { 0 };
    mq.imr_multiaddr.s_addr = htonl(0xE00000FBu);
    mq.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
    if (setsockopt(a.s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) != 0 ||
        bind(a.s, (struct sockaddr *)&any, sizeof any) != 0 ||
        setsockopt(a.s, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mq, sizeof mq) != 0) {
        fprintf(stderr, "cannot bind 5353 or join 224.0.0.251 on lo: skipped\n");
        test_sock_close(a.s);
        return 77;
    }
    test_sock_rcvtimeo(a.s, 50);
    if (!lo_multicast_works(a.s)) {
        fprintf(stderr, "multicast over lo is not delivered here: skipped\n");
        test_sock_close(a.s);
        return 77;
    }
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    a.l = &l;
    static pkt p;
    for (int k = 0; k < 11; k++) { /* 319 PTR-only names that are never answered */
        ptr_flood_pkt(&p, k * 29, 29);
        CHECK(send_pkt(&l, &p) == 0);
    }
    pkt_init(&p);
    add_ptr(&p, S1, g_rfqn);
    CHECK(send_pkt(&l, &p) == 0);
    plat_sock s[1] = { l.rx };
    const char *names[] = { "testif" };
    snc_test_discover_socks(c, s, names, 1, 1, g_snd.port);
    plat_thread *rt = plat_thread_start(ask_run, &a);
    CHECK(rt);
    static note_rec nr;
    memset(&nr, 0, sizeof nr);
    adv_arg aa = { c, &nr };
    plat_thread *t = plat_thread_start(adv_run, &aa);
    CHECK(t);
    int rc = snc_discover(c, REASK_ROUNDS * 1000 + 300, on_found_note, &nr);
    plat_thread_join(t);
    atomic_store(&a.stop, 1);
    plat_thread_join(rt);
    test_sock_close(a.s);
    disc_stats ds;
    snc_test_disc_stats(c, &ds);
    fprintf(stderr, "reask: rounds=%u followups=%u rotated=%u answered=%d\n", ds.rounds,
            ds.followups, ds.rotated, atomic_load(&a.answered));
    CHECK(rc == SNC_OK);
    CHECK(find(&nr.r, g_rinst, NULL) >= 0);
    CHECK(atomic_load(&a.answered) >= 1);
    CHECK(ds.rotated == ds.rounds * DISC_ROTATE_MAX); /* every round re-asks a full budget */
    CHECK(ds.rounds >= 320 / DISC_ROTATE_MAX);       /* it was the rotation, not an early ask */
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* ---- name limits ------------------------------------------------------------- */

/* A label of n octets: s, a NUL, then filler, so that it reads as s. */
static void put_label(pkt *p, const char *s, size_t n)
{
    size_t l = strlen(s);
    p->b[p->n++] = (uint8_t)n;
    memcpy(p->b + p->n, s, l);
    memset(p->b + p->n + l, 'x', n - l);
    if (n > l) p->b[p->n + l] = 0;
    p->n += n;
}

/* n octets of 'a'..., NUL-terminated, as one label. */
static const char *long_label(char *buf, size_t n)
{
    memset(buf, 'a', n);
    buf[n] = 0;
    return buf;
}

/* One datagram with a device whose SRV target (and A record's name) is host. */
static int browse_host(const char *host, rec *r)
{
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    pkt p;
    pkt_init(&p);
    add_device(&p, S1, "dev", 9000, host, ip, txt);
    CHECK(send_pkt(&l, &p) == 0);
    memset(r, 0, sizeof *r);
    const char *names[] = { "testif" };
    CHECK(browse(c, &l, names, 1, r) == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    return 0;
}

/* An SRV target with a label of 64 octets or more, or of more than 255 octets in all, is
 * not taken; the longest ones that a name can have are. */
static int disc_name_limits(void)
{
    static rec r;
    char a[200], b[200], host[1100];
    static const struct {
        size_t n;
        int    want;
    } lab[] = { { 63, 1 }, { 64, 0 }, { 100, 0 }, { 191, 0 } };
    for (size_t i = 0; i < sizeof lab / sizeof *lab; i++) {
        snprintf(host, sizeof host, "%s.local", long_label(a, lab[i].n));
        CHECK(browse_host(host, &r) == 0);
        CHECK(r.n == lab[i].want);
        if (r.n) CHECK(strcmp(r.f[0].host, host) == 0);
    }
    long_label(a, 63);
    for (size_t n = 61; n <= 62; n++) { /* 255 octets encoded, then 256 */
        snprintf(host, sizeof host, "%s.%s.%s.%s", a, a, a, long_label(b, n));
        CHECK(browse_host(host, &r) == 0);
        CHECK(r.n == (n == 61));
    }
    snprintf(host, sizeof host, "%s.%s.%s.%s.%s", a, a, a, a, a);
    CHECK(browse_host(host, &r) == 0);
    CHECK(r.n == 0);
    return 0;
}

/* The same limit for a record's own name, a PTR's target and a name reached by a pointer. */
static int disc_name_limits_everywhere(void)
{
    const uint8_t ip[4] = { 10, 0, 0, 7 };
    const char *txt[] = { "type=s1", NULL };
    static const char fqn[] = "dev._sled_s1._udp.local";
    for (int k = 0; k < 8; k++) {
        for (size_t n = 63; n <= 64; n++) {
            snc_ctx *c = snc_ctx_new(NULL);
            lsock l;
            CHECK(c && lsock_open(&l) == 0);
            pkt p;
            pkt_init(&p);
            size_t s;
            char lab[80];
            if (k == 0) { /* the PTR's name, in one label */
                put_label(&p, "_sled_s1._udp.local.", n);
                p.b[p.n++] = 0;
                s = rr_hdr(&p, 12);
                put_name(&p, fqn);
                rr_end(&p, s);
            } else if (k == 1) { /* its target */
                s = rr_begin(&p, S1, 12);
                put_label(&p, "dev._sled_s1._udp.local.", n);
                p.b[p.n++] = 0;
                rr_end(&p, s);
            } else {
                add_ptr(&p, S1, fqn);
            }
            add_txt(&p, fqn, txt);
            if (k >= 2) { /* the SRV target, and the A record's name: a pointer to a name elsewhere */
                size_t o = p.n; /* a TXT record nobody asked for */
                char nm[90];
                /* the long label: at the pointer, after one at it (3) or two (5), after one before
                 * the pointer (4), at a second pointer (6) and after one at it (7) */
                snprintf(nm, sizeof nm, "%s%s", k == 3 || k == 7 ? "ok." : k == 5 ? "ok.ok." : "", long_label(lab, n));
                add_txt(&p, nm, txt);
                if (k >= 6) { /* "ok" and a pointer to it, in a TXT record of its own */
                    size_t o2 = p.n;
                    p.b[p.n++] = 2;
                    p.b[p.n++] = 'o';
                    p.b[p.n++] = 'k';
                    put_ptr16(&p, o);
                    s = rr_hdr(&p, 16);
                    p.b[p.n++] = 0;
                    rr_end(&p, s);
                    o = o2;
                }
                size_t before = k == 4 || k >= 6 ? 3 : 0;
                s = rr_begin(&p, fqn, 33);
                put16(&p, 0);
                put16(&p, 0);
                put16(&p, 9000);
                memcpy(p.b + p.n, "\2ok", before);
                p.n += before;
                put_ptr16(&p, o);
                rr_end(&p, s);
                memcpy(p.b + p.n, "\2ok", before);
                p.n += before;
                put_ptr16(&p, o);
                s = rr_hdr(&p, 1);
                memcpy(p.b + p.n, ip, 4);
                p.n += 4;
                rr_end(&p, s);
            } else {
                add_srv(&p, fqn, 9000, "h.local");
                add_a(&p, "h.local", ip);
            }
            CHECK(send_pkt(&l, &p) == 0);
            static rec r;
            memset(&r, 0, sizeof r);
            const char *names[] = { "testif" };
            CHECK(browse(c, &l, names, 1, &r) == 0);
            if (r.n != (n == 63)) fprintf(stderr, "k=%d n=%zu: %d\n", k, n, r.n);
            CHECK(r.n == (n == 63));
            snc_ctx_free(c);
            plat_sock_close(l.rx);
        }
    }
    return 0;
}

/* A query datagram that is exactly its header and its questions, each name within the limits. */
static int query_well_formed(const uint8_t *b, size_t n)
{
    if (n < 12 || b[2] || b[3] || memcmp(b + 6, "\0\0\0\0\0\0", 6) != 0) return 0;
    size_t off = 12;
    for (unsigned q = (unsigned)b[4] << 8 | b[5]; q; q--) {
        size_t total = 1;
        while (off < n && b[off]) {
            if (b[off] > 63) return 0;
            total += 1u + b[off];
            off += 1u + b[off];
        }
        off += 1 + 4;
        if (off > n || total > 255) return 0;
        if (b[off - 4] != 0 || (b[off - 2] & 0x7f) != 0 || b[off - 1] != 1) return 0; /* type < 256, class IN */
    }
    return off == n;
}

/* Every query the browse sends is well formed, whatever names the answers held. */
static int disc_queries_well_formed(void)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(s >= 0);
    int one = 1;
    struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = htons(5353) };
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    struct ip_mreq mq = { 0 };
    mq.imr_multiaddr.s_addr = htonl(0xE00000FBu);
    mq.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
    if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) != 0 ||
        bind(s, (struct sockaddr *)&any, sizeof any) != 0 ||
        setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mq, sizeof mq) != 0) {
        fprintf(stderr, "cannot bind 5353 or join 224.0.0.251 on lo: skipped\n");
        test_sock_close(s);
        return 77;
    }
    test_sock_rcvtimeo(s, 50);
    if (!lo_multicast_works(s)) {
        fprintf(stderr, "multicast over lo is not delivered here: skipped\n");
        test_sock_close(s);
        return 77;
    }
    snc_ctx *c = snc_ctx_new(NULL);
    lsock l;
    CHECK(c && lsock_open(&l) == 0);
    /* SRVs only: the browse asks for each one's TXT and for its target's address. */
    char a63[64], a64[65], a191[192];
    long_label(a63, 63);
    long_label(a64, 64);
    long_label(a191, 191);
    memset(a64, 'b', 64);
    memset(a191, 'c', 191);
    const char *targets[] = { a63, a64, a191, "okhost" };
    pkt p;
    for (int i = 0; i < 4; i++) {
        char fqn[64];
        snprintf(fqn, sizeof fqn, "dev%d._sled_s1._udp.local", i);
        pkt_init(&p);
        add_ptr(&p, S1, fqn);
        add_srv(&p, fqn, 9000, targets[i]);
        CHECK(send_pkt(&l, &p) == 0);
    }
    /* A label that holds dots: the instance "x..y", and the target ".z". */
    for (int i = 0; i < 2; i++) {
        pkt_init(&p);
        size_t st = rr_begin(&p, S1, 12);
        put_label(&p, i ? "dots" : "x..y", 4);
        put_name(&p, S1);
        rr_end(&p, st);
        if (i) {
            st = rr_begin(&p, "dots._sled_s1._udp.local", 33);
            put16(&p, 0);
            put16(&p, 0);
            put16(&p, 9000);
            put_label(&p, ".z", 2);
            p.b[p.n++] = 0;
            rr_end(&p, st);
        }
        CHECK(send_pkt(&l, &p) == 0);
    }
    static rec r;
    memset(&r, 0, sizeof r);
    const char *names[] = { "testif" };
    CHECK(browse_q(c, &l, names, 1, &r, 1) == 0);
    int total = 0, ok63 = 0, okhost = 0, okdots = 0, bad = 0;
    for (;;) {
        static uint8_t b[9000];
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        long n = recvfrom(s, (char *)b, sizeof b, 0, (struct sockaddr *)&from, &fl);
        if (n < 0) break;
        if (ntohs(from.sin_port) != l.port) continue; /* not the browse's */
        total++;
        bad += !query_well_formed(b, (size_t)n);
        ok63 += has_bytes(b, n, a63, 63);
        okhost += has_bytes(b, n, "okhost", 6);
        okdots += has_bytes(b, n, "dots", 4);
        bad += has_bytes(b, n, "bbbbbbbb", 8) || has_bytes(b, n, "cccccccc", 8);
    }
    fprintf(stderr, "queries: total=%d bad=%d ok63=%d okhost=%d okdots=%d\n", total, bad, ok63, okhost,
            okdots);
    CHECK(ok63 > 0 && okhost > 0 && okdots > 0);
    CHECK(bad == 0);
    CHECK(r.n == 0);
    snc_ctx_free(c);
    plat_sock_close(l.rx);
    test_sock_close(s);
    return 0;
}

/* ---- interfaces that change during a browse --------------------------------- */

/* The sockets plat_mdns_open gave while g_fake_open is set: on loopback, whatever the address. */
#define OPENS_MAX 64
static struct {
    plat_sock s;
    uint8_t   ip[4];
    uint16_t  port;
    int       closed;
} g_open[OPENS_MAX];
static atomic_int g_nopen; /* how many; an entry is complete before it is counted */
static int        g_fake_open, g_open_fail, g_open_tries;

static int open_now(void) /* sockets of the browse that are open */
{
    int k = 0;
    for (int i = 0; i < atomic_load(&g_nopen); i++) k += !g_open[i].closed;
    return k;
}

plat_sock __real_plat_mdns_open(const uint8_t ip[4]);
plat_sock __wrap_plat_mdns_open(const uint8_t ip[4]);
plat_sock __wrap_plat_mdns_open(const uint8_t ip[4])
{
    if (!g_fake_open) return __real_plat_mdns_open(g_open_as[0] ? g_open_as : ip);
    g_open_tries++;
    int n = atomic_load(&g_nopen);
    lsock l;
    /* A browse has room for 16: one more is counted as asked for, but not given. */
    if (g_open_fail || open_now() >= 16 || n == OPENS_MAX || lsock_open(&l) != 0) return PLAT_BAD_SOCK;
    g_open[n].s = l.rx;
    g_open[n].port = l.port;
    g_open[n].closed = 0;
    memcpy(g_open[n].ip, ip, 4);
    atomic_store(&g_nopen, n + 1);
    return l.rx;
}

/* The faked interfaces have no 5353 socket: the cases count and feed the sockets above alone. */
plat_sock __real_plat_mdns_member_open(const uint8_t ip[4]);
plat_sock __wrap_plat_mdns_member_open(const uint8_t ip[4]);
static atomic_int g_member_fail; /* not 0: it opens none */
plat_sock __wrap_plat_mdns_member_open(const uint8_t ip[4])
{
    if (g_fake_open || atomic_load(&g_member_fail)) return PLAT_BAD_SOCK;
    return __real_plat_mdns_member_open(g_open_as[0] ? g_open_as : ip);
}

void __real_plat_sock_close(plat_sock s);
void __wrap_plat_sock_close(plat_sock s);
void __wrap_plat_sock_close(plat_sock s)
{
    for (int i = atomic_load(&g_nopen) - 1; i >= 0; i--) /* the last: a number is used again */
        if (g_open[i].s == s && !g_open[i].closed) {
            g_open[i].closed = 1;
            break;
        }
    __real_plat_sock_close(s);
}

#ifdef __linux__
/* A browse of this run's own type on the real interfaces, its datagrams naming it counted
 * (g_counted) from g_csock. 77 when no interface has a 5353 socket. */
static snc_disc *count_open(rec *r, char svc[48], size_t *nm)
{
    char svc_local[56];
    uint8_t q[64];
    size_t ql;
    uniq_type(svc, svc_local, q, &ql);
    memcpy(g_cname, q, ql);
    g_cname_n = ql;
    atomic_store(&g_csock, -1);
    atomic_store(&g_counted, 0);
    const char *const types[] = { svc };
    snc_disc *d = disc_new(on_found, r, 1, 5353, types, 1);
    if (!d) return NULL;
    disc_open_ifaces(d);
    *nm = 0;
    for (size_t i = 0; i < disc_nsocks(d); i++) *nm += disc_member_sock(d, i) != PLAT_BAD_SOCK;
    return d;
}

/* Pump d at now, which starts no round, as its sockets become readable, until done(d) or 2 s. */
static int pump_until(snc_disc *d, uint64_t now, int (*done)(snc_disc *))
{
    for (uint64_t end = plat_mono_ms() + 2000; !done(d) && plat_mono_ms() < end;) {
        plat_sock ss[32];
        int rd[32], n = 0;
        for (size_t i = 0; i < disc_nsocks(d); i++) {
            if (disc_sock(d, i) != PLAT_BAD_SOCK) ss[n++] = disc_sock(d, i);
            if (disc_member_sock(d, i) != PLAT_BAD_SOCK) ss[n++] = disc_member_sock(d, i);
        }
        (void)plat_poll(ss, n, 50, rd);
        disc_pump(d, now);
    }
    return done(d);
}

/* Datagrams sent from d's own-port sockets carrying the n octets at b. */
static int sent_from_own(snc_disc *d, const char *b, size_t n)
{
    int k = 0;
    for (int j = 0; j < atomic_load(&g_nsends); j++)
        for (size_t i = 0; i < disc_nsocks(d); i++)
            k += disc_sock(d, i) != PLAT_BAD_SOCK && g_sends[j].s == (int)disc_sock(d, i) &&
                 has_bytes(g_sends[j].b, (long)g_sends[j].n, b, n);
    return k;
}

static int g_wait_followups; /* followups_reached: the follow-ups to wait for */
static int followups_reached(snc_disc *d)
{
    disc_stats st;
    disc_get_stats(d, &st);
    return (int)st.followups >= g_wait_followups;
}

/* Guard: a querier on 5353 asks again at intervals that at least double (RFC 6762 5.2). Over
 * 16 one-second rounds each interface asks from 5353 in rounds 1, 3, 7 and 15 only: the first
 * question goes out from its own port alone. */
static int issue1_5353_backoff(void)
{
    static rec r;
    memset(&r, 0, sizeof r);
    char svc[48];
    size_t nm;
    snc_disc *d = count_open(&r, svc, &nm);
    CHECK(d);
    if (nm == 0) {
        disc_free(d);
        return 77; /* no 5353 socket here */
    }
    int per[16], wrong = 0;
    for (int k = 0; k < 16; k++) {
        int before = atomic_load(&g_counted);
        disc_pump(d, (uint64_t)k * 1000);
        per[k] = atomic_load(&g_counted) - before;
        int want = (k == 1 || k == 3 || k == 7 || k == 15) ? (int)nm : 0;
        if (per[k] != want) {
            fprintf(stderr, "round %d asked from 5353 %d times, not %d\n", k, per[k], want);
            wrong++;
        }
    }
    disc_free(d);
    g_cname_n = 0;
    CHECK(wrong == 0);
    return 0;
}

/* Guard: a 5353 socket that did not open is opened again in a later round, here round 3, and
 * asks in the round after, its rounds counted from then: round 4, which a count from the
 * browse's start skips. */
static int issue1_5353_reopened(void)
{
    static rec r;
    memset(&r, 0, sizeof r);
    char svc[48];
    size_t nm;
    snc_disc *d = count_open(&r, svc, &nm); /* can a 5353 socket open here at all? */
    CHECK(d);
    disc_free(d);
    if (nm == 0) return 77;
    atomic_store(&g_member_fail, 1);
    d = count_open(&r, svc, &nm);
    CHECK(d && nm == 0);
    disc_pump(d, 0);
    disc_pump(d, 1000);
    disc_pump(d, 2000);
    CHECK(atomic_load(&g_counted) == 0);
    atomic_store(&g_member_fail, 0);
    disc_pump(d, 3000); /* the round reopens it: its own round 0, from its own port alone */
    size_t now_m = 0;
    for (size_t i = 0; i < disc_nsocks(d); i++) now_m += disc_member_sock(d, i) != PLAT_BAD_SOCK;
    int at_open = atomic_load(&g_counted);
    disc_pump(d, 4000); /* its round 1 */
    int asked = atomic_load(&g_counted);
    disc_free(d);
    g_cname_n = 0;
    CHECK(now_m > 0); /* opened again */
    CHECK(at_open == 0);
    CHECK(asked == (int)now_m);
    return 0;
}

/* Guard: a follow-up goes out from the own port alone. An answer by multicast that gives one
 * instance's PTR and TXT but no SRV, and another's PTR, SRV and TXT but no address, makes the
 * browse ask for the SRV and the address, and the sockets on port 5353 send only the PTR
 * questions of rounds 1 and 3 (issue1_5353_backoff), none of the follow-ups. */
static int issue1_followup_own_port(void)
{
    static mcast_peer pr;
    memset(&pr, 0, sizeof pr);
    unsigned idx = 0;
    int rc = mcast_peer_open(&pr, &idx);
    if (rc) return rc;
    static rec r;
    memset(&r, 0, sizeof r);
    char svc[48];
    size_t nm;
    snc_disc *d = count_open(&r, svc, &nm);
    CHECK(d);
    if (nm == 0) {
        disc_free(d);
        test_sock_close(pr.s);
        return 77;
    }
    disc_pump(d, 0);
    char svc_local[56], fqn[128], fqn2[128], host[64];
    snprintf(svc_local, sizeof svc_local, "%s.local", svc);
    snprintf(fqn, sizeof fqn, "snc-fu-%d.%s", (int)getpid(), svc_local);
    snprintf(fqn2, sizeof fqn2, "snc-fa-%d.%s", (int)getpid(), svc_local);
    snprintf(host, sizeof host, "h-%d.%s", (int)getpid(), svc_local); /* names the type: counted */
    const char *txt[] = { "type=s1", NULL };
    static pkt q;
    pkt_init(&q);
    add_ptr(&q, svc_local, fqn);
    add_txt(&q, fqn, txt);
    add_ptr(&q, svc_local, fqn2);
    add_srv(&q, fqn2, 9000, host);
    add_txt(&q, fqn2, txt);
    pkt_done(&q);
    struct sockaddr_in group = { .sin_family = AF_INET, .sin_port = htons(5353) };
    group.sin_addr.s_addr = htonl(0xE00000FBu);
    atomic_store(&g_nsends, 0);
    CHECK(sendto(pr.s, (const char *)q.b, (int)q.n, 0, (struct sockaddr *)&group, sizeof group) ==
          (long)q.n);
    atomic_store(&g_counted, 0); /* the peer's answer, from its own socket on 5353 */
    g_wait_followups = 2;
    (void)pump_until(d, 100, followups_reached); /* before round 1 */
    disc_stats st;
    disc_get_stats(d, &st);
    char l1[24], l2[24];
    int n1 = snprintf(l1, sizeof l1, "snc-fu-%d", (int)getpid());
    int n2 = snprintf(l2, sizeof l2, "h-%d", (int)getpid());
    int own_srv = sent_from_own(d, l1, (size_t)n1), own_a = sent_from_own(d, l2, (size_t)n2);
    for (uint64_t now = 1000; now <= 3000; now += 1000) disc_pump(d, now); /* re-asked */
    disc_stats end;
    disc_get_stats(d, &end);
    int asked = atomic_load(&g_counted);
    disc_free(d);
    g_cname_n = 0;
    test_sock_close(pr.s);
    CHECK(st.followups >= 2); /* the SRV and the address were asked for */
    CHECK(own_srv >= 1 && own_a >= 1); /* from the own port */
    CHECK(end.followups > st.followups); /* and asked again */
    /* PTR questions from 5353 in rounds 1 and 3; none of the follow-ups */
    if (asked != (int)(2 * nm)) fprintf(stderr, "sent from 5353 %d times, not 2 x %zu\n", asked, nm);
    CHECK(asked == (int)(2 * nm));
    return 0;
}

/* Guard: a slot whose own socket has failed still asks from its 5353 socket. */
static int issue1_own_socket_failed(void)
{
    static rec r;
    memset(&r, 0, sizeof r);
    char svc[48];
    size_t nm;
    snc_disc *d = count_open(&r, svc, &nm);
    CHECK(d);
    size_t i = 0;
    while (i < disc_nsocks(d) && disc_member_sock(d, i) == PLAT_BAD_SOCK) i++;
    if (i == disc_nsocks(d)) {
        disc_free(d);
        return 77;
    }
    disc_pump(d, 0);
    atomic_store(&g_csock, (int)disc_member_sock(d, i));
    atomic_store(&g_counted, 0);
    atomic_store(&plat_test_recv_sock, (intptr_t)disc_sock(d, i));
    atomic_store(&plat_test_recv_errno, EBADF);
    disc_pump(d, 1000); /* reads the own socket, which fails, then round 1 asks */
    atomic_store(&plat_test_recv_errno, 0);
    atomic_store(&plat_test_recv_sock, (intptr_t)PLAT_BAD_SOCK);
    CHECK(disc_sock(d, i) == PLAT_BAD_SOCK);
    int asked = atomic_load(&g_counted);
    disc_free(d);
    g_cname_n = 0;
    atomic_store(&g_csock, -1);
    CHECK(asked == 1);
    return 0;
}
#endif

static int opened_for(int i, unsigned net) /* g_open[i] is open, for 127.<net>.0.1 */
{
    const uint8_t ip[4] = { 127, (uint8_t)net, 0, 1 };
    return i < atomic_load(&g_nopen) && !g_open[i].closed && memcmp(g_open[i].ip, ip, 4) == 0;
}

/* Interface <name> with the address 127.<net>.0.1/8, which the tests' sender is on the link of. */
#define IF_FL(name, idx, net, fl) { name, idx, fl, { 127, net, 0, 1 }, { 127, net, 0, 1 }, 8 }
#define IF_(name, idx, net) IF_FL(name, idx, net, PLAT_IF_UP | PLAT_IF_MULTICAST)
#define DOWN_(name, idx, net) IF_FL(name, idx, net, PLAT_IF_MULTICAST)

/* A browse driven by hand, on fake sockets and a list of interfaces, a second a step. */
typedef struct {
    snc_disc *d;
    uint64_t  now;
    rec       r;
    const addr_list *l;
} fbrowse;

static fbrowse g_fb;

static int fb_open(const addr_list *l, int queries)
{
    static const char *const svc[] = { "_sled_s1._udp" };
    fbrowse *b = &g_fb;
    if (g_snd.s == PLAT_BAD_SOCK && sender_open(&g_snd) != 0) return -1;
    g_fake_open = 1;
    b->now = 1000;
    b->l = l;
    b->d = disc_new(on_found, &b->r, queries, g_snd.port, svc, 1);
    atomic_store(&g_addrs, (addr_list *)l);
    return b->d ? disc_open_ifaces(b->d) : -1;
}

static void fb_round(const addr_list *l) /* the next round, with this list */
{
    atomic_store(&g_addrs, (addr_list *)l);
    disc_pump(g_fb.d, g_fb.now);
    g_fb.now += 1000;
}

/* Everything queued is read, without a round. */
static void fb_read(void)
{
    uint64_t end = plat_mono_ms() + 100;
    while (plat_mono_ms() < end) {
        disc_pump(g_fb.d, g_fb.now - 1);
        usleep(5000);
    }
}

static int fb_send(int i, const char *inst) /* a device answers on g_open[i] */
{
    lsock l = { g_open[i].s, g_open[i].port };
    if (send_device(&l, inst) != 0) return 1;
    fb_read();
    return 0;
}

static int fb_end(void)
{
    disc_free(g_fb.d);
    return open_now() == 0;
}

/* An interface that comes up during a browse is browsed from the next round on. */
static int disc_iface_up(void)
{
    static const addr_list before = { { IF_("eth0", 2, 1), DOWN_("eth1", 3, 2) }, 2 },
                           after = { { IF_("eth0", 2, 1), IF_("eth1", 3, 2) }, 2 };
    CHECK(fb_open(&before, 0) == 1);
    fb_round(&before);
    atomic_store(&g_addrs, (addr_list *)&after);
    fb_read(); /* no round yet */
    CHECK(disc_nsocks(g_fb.d) == 1);
    fb_round(&after);
    CHECK(disc_nsocks(g_fb.d) == 2 && opened_for(0, 1) && opened_for(1, 2));
    CHECK(fb_send(1, "new") == 0);
    CHECK(g_fb.r.n == 1 && find(&g_fb.r, "new", "eth1") == 0);
    CHECK(fb_send(0, "old") == 0);
    CHECK(g_fb.r.n == 2 && find(&g_fb.r, "old", "eth0") == 1);
    CHECK(fb_end());
    return 0;
}

/* So is one that gets its first address. */
static int disc_iface_first_addr(void)
{
    static const addr_list before = { { IF_("eth0", 2, 1) }, 1 },
                           after = { { IF_("eth1", 3, 2), IF_("eth0", 2, 1) }, 2 },
                           last = { { IF_("eth2", 4, 3) }, 1 };
    CHECK(fb_open(&before, 0) == 1);
    fb_round(&before);
    fb_round(&after);
    CHECK(disc_nsocks(g_fb.d) == 2 && opened_for(0, 1) && opened_for(1, 2));
    CHECK(fb_send(1, "new") == 0);
    CHECK(g_fb.r.n == 1 && find(&g_fb.r, "new", "eth1") == 0);
    /* One that comes as the others go may get the number of a socket just closed. */
    fb_round(&last);
    CHECK(disc_nsocks(g_fb.d) == 3 && open_now() == 1 && opened_for(2, 3));
    CHECK(disc_sock(g_fb.d, 0) == PLAT_BAD_SOCK && disc_sock(g_fb.d, 1) == PLAT_BAD_SOCK);
    for (int i = 0; i < 6; i++) {
        char inst[16];
        snprintf(inst, sizeof inst, "last%d", i);
        CHECK(fb_send(2, inst) == 0);
        CHECK(g_fb.r.n == i + 2 && find(&g_fb.r, inst, "eth2") == i + 1);
    }
    CHECK(fb_end());
    return 0;
}

/* An address that is replaced has its socket replaced, whether the interface has an index or
 * goes by its name. */
static int disc_iface_addr_replaced(void)
{
    static const addr_list li[2][2] = {
        { { { IF_("eth0", 2, 1) }, 1 }, { { IF_("eth0", 2, 9) }, 1 } },
        { { { IF_("vip", 0, 1), IF_("vip2", 0, 3) }, 2 }, { { IF_("vip", 0, 9), IF_("vip2", 0, 3) }, 2 } },
    };
    for (int k = 0; k < 2; k++) {
        int n0 = atomic_load(&g_nopen), n = (int)li[k][0].n;
        memset(&g_fb.r, 0, sizeof g_fb.r);
        CHECK(fb_open(&li[k][0], 0) == n);
        fb_round(&li[k][0]);
        fb_round(&li[k][1]);
        fb_round(&li[k][1]); /* changes nothing more */
        CHECK(atomic_load(&g_nopen) == n0 + n + 1);
        CHECK(disc_nsocks(g_fb.d) == (size_t)n); /* the same slot */
        CHECK(open_now() == n && g_open[n0].closed && opened_for(n0 + n, 9));
        CHECK(disc_sock(g_fb.d, 0) == g_open[n0 + n].s);
        CHECK(fb_send(n0 + n, "new") == 0);
        CHECK(g_fb.r.n == 1 && find(&g_fb.r, "new", k ? "vip" : "eth0") == 0);
        CHECK(fb_end());
    }
    return 0;
}

/* A device reported on an interface is not reported again on it, whatever the interface goes
 * through; one not yet reported is. */
static int disc_iface_no_repeat(void)
{
    static const addr_list one = { { IF_("eth0", 2, 1) }, 1 }, none = { .n = 0 };
    static const addr_list steps[] = {
        { { IF_("eth0", 2, 9) }, 1 },                      /* another address */
        { { IF_("eth0", 2, 1) }, 1 },                      /* and back */
        { { IF_("eth0", 7, 1) }, 1 },                      /* made anew: another index */
        { { IF_("eth1", 8, 5), IF_("eth0", 7, 1) }, 2 },   /* another before it */
        { { IF_("eth0:1", 9, 6) }, 1 },                    /* made anew, an alias label first */
    };
    for (int gone = 0; gone < 2; gone++) { /* seen gone between the steps, or not */
        int at = atomic_load(&g_nopen);
        memset(&g_fb.r, 0, sizeof g_fb.r);
        CHECK(fb_open(&one, 0) == 1);
        fb_round(&one);
        CHECK(fb_send(at, "dev") == 0);
        CHECK(g_fb.r.n == 1);
        for (int i = 0; i < 5; i++) {
            char inst[16];
            snprintf(inst, sizeof inst, "dev%d", i);
            if (gone) {
                fb_round(&none);
                CHECK(open_now() == 0 && disc_sock(g_fb.d, 0) == PLAT_BAD_SOCK);
            }
            fb_round(&steps[i]);
            CHECK(open_now() == (int)steps[i].n && disc_nsocks(g_fb.d) == (i < 3 ? 1u : 2u));
            for (at = 0; g_open[at].closed || g_open[at].s != disc_sock(g_fb.d, 0);) at++;
            CHECK(fb_send(at, "dev") == 0);
            CHECK(g_fb.r.n == i + 1);
            CHECK(fb_send(at, inst) == 0);
            CHECK(g_fb.r.n == i + 2 && find(&g_fb.r, inst, i < 4 ? "eth0" : "eth0:1") == i + 1);
        }
        CHECK(fb_end());
    }
    return 0;
}

/* An interface that is renamed while it is open keeps its slot under the new name, and the old
 * name is free for another. One that comes when another is gone is not taken for it, even with
 * its index. An interface without an index is told by its name. */
static int disc_iface_renamed(void)
{
    static const addr_list one = { { IF_("eth0", 2, 1) }, 1 }, lan = { { IF_("lan0", 2, 1) }, 1 },
                           swap = { { IF_("eth0", 5, 3), IF_("lan0", 2, 1) }, 2 },
                           anew = { { IF_("lan0", 8, 1) }, 1 }, usb = { { IF_("usb7", 8, 1) }, 1 },
                           twins = { { IF_("usb7", 8, 1), IF_("usb7", 11, 4) }, 2 },
                           usb8 = { { IF_("usb8", 8, 1) }, 1 },
                           noidx = { { IF_("usb7", 0, 1) }, 1 }, tap0 = { { IF_("tap", 0, 6) }, 1 },
                           tap12 = { { IF_("tap", 12, 6) }, 1 }, tun12 = { { IF_("tun", 12, 6) }, 1 },
                           tun = { { IF_("tun", 12, 7) }, 1 }, tun1 = { { IF_("tun1", 13, 8) }, 1 };
    CHECK(fb_open(&one, 0) == 1);
    fb_round(&one);
    CHECK(fb_send(0, "dev") == 0);
    fb_round(&lan);
    CHECK(g_open_tries == 1);
    fb_round(&swap);
    CHECK(g_open_tries == 2 && disc_nsocks(g_fb.d) == 2 && opened_for(0, 1) && opened_for(1, 3));
    CHECK(fb_send(0, "dev") == 0 && fb_send(0, "dev2") == 0 && fb_send(1, "dev") == 0);
    CHECK(g_fb.r.n == 3);
    CHECK(find(&g_fb.r, "dev2", "lan0") == 1 && find(&g_fb.r, "dev", "eth0") == 0);
    CHECK(strcmp(g_fb.r.f[2].instance, "dev") == 0 && strcmp(g_fb.r.f[2].ifname, "eth0") == 0);
    fb_round(&anew);
    CHECK(g_open_tries == 3 && disc_nsocks(g_fb.d) == 2 && disc_sock(g_fb.d, 0) == g_open[2].s);
    CHECK(fb_send(2, "dev") == 0);
    CHECK(g_fb.r.n == 3); /* on lan0, renamed and made anew: still reported */
    static const addr_list none = { .n = 0 };
    fb_round(&none);
    fb_round(&usb);
    CHECK(g_open_tries == 4 && disc_nsocks(g_fb.d) == 3);
    CHECK(fb_send(3, "dev") == 0);
    CHECK(g_fb.r.n == 4 && strcmp(g_fb.r.f[3].ifname, "usb7") == 0);
    fb_round(&noidx);
    fb_round(&usb8); /* it still has its index */
    CHECK(g_open_tries == 4);
    fb_round(&twins);
    CHECK(g_open_tries == 5 && disc_nsocks(g_fb.d) == 4 && opened_for(3, 1) && opened_for(4, 4));
    /* An index that is learnt later tells the interface from then on. */
    fb_round(&tap0);
    CHECK(g_open_tries == 6 && disc_nsocks(g_fb.d) == 5);
    fb_round(&tap12);
    fb_round(&tun12);
    CHECK(g_open_tries == 6 && opened_for(5, 6));
    fb_round(&tun);
    fb_round(&tun1); /* not tun's slot: only an alias label is left out of a name */
    CHECK(g_open_tries == 8 && disc_nsocks(g_fb.d) == 6);
    CHECK(fb_end());
    return 0;
}

/* Unchanged: SNC_EIO when no interface can be opened at the start; afterwards a browse outlives
 * its last interface. */
static int disc_iface_none(void)
{
    static const addr_list none = { .n = 0 },
                           unusable = { { DOWN_("eth0", 2, 1), IF_FL("lo", 1, 0, PLAT_IF_UP | PLAT_IF_MULTICAST | PLAT_IF_LOOPBACK),
                                          IF_FL("ppp0", 4, 3, PLAT_IF_UP | PLAT_IF_MULTICAST | PLAT_IF_P2P),
                                          IF_FL("nomc", 5, 4, PLAT_IF_UP) }, 4 },
                           one = { { IF_("eth0", 2, 1) }, 1 };
    snc_ctx *c = snc_ctx_new(NULL);
    CHECK(c);
    static rec r;
    g_fake_open = 1;
    atomic_store(&g_addrs, (addr_list *)&none);
    CHECK(snc_discover(c, 50, on_found, &r) == SNC_EIO);
    atomic_store(&g_addrs, (addr_list *)&unusable);
    CHECK(snc_discover(c, 50, on_found, &r) == SNC_EIO);
    CHECK(g_open_tries == 0);
    atomic_store(&g_addrs, (addr_list *)&one);
    g_open_fail = 1;
    CHECK(snc_discover(c, 50, on_found, &r) == SNC_EIO);
    g_open_fail = 0;
    atomic_store(&g_addrs_fail, 1);
    CHECK(snc_discover(c, 50, on_found, &r) == SNC_EIO);
    atomic_store(&g_addrs_fail, 0);
    snc_ctx_free(c);
    CHECK(fb_open(&one, 0) == 1);
    fb_round(&one);
    fb_round(&unusable);
    CHECK(open_now() == 0);
    fb_round(&none);
    fb_round(&one);
    CHECK(open_now() == 1);
    CHECK(fb_send(1, "dev") == 0);
    CHECK(g_fb.r.n == 1);
    CHECK(fb_end());
    return 0;
}

/* What changes nothing opens and closes nothing: the same list, an address beside the one in
 * use, one removed and added again between two looks, a list that cannot be read. */
static int disc_iface_no_churn(void)
{
    static const addr_list same = { { IF_("eth0", 2, 1), IF_("eth1", 3, 2) }, 2 },
                           more = { { IF_("eth1", 3, 7), IF_("eth0:1", 2, 8), IF_("eth1", 3, 2), IF_("eth0", 2, 1) }, 4 },
                           none = { .n = 0 };
    CHECK(fb_open(&same, 0) == 2);
    for (int i = 0; i < 5; i++) fb_round(i & 1 ? &more : &same);
    atomic_store(&g_addrs, (addr_list *)&none);
    fb_read();
    fb_round(&same);
    atomic_store(&g_addrs_fail, 1);
    fb_round(&none);
    atomic_store(&g_addrs_fail, 0);
    CHECK(g_open_tries == 2 && open_now() == 2);
    /* A link that flaps costs one socket a round, closed again. */
    for (int i = 0; i < 20; i++) {
        fb_round(i & 1 ? &same : &none);
        CHECK(open_now() == (i & 1 ? 2 : 0));
    }
    CHECK(g_open_tries == 2 + 20 && disc_nsocks(g_fb.d) == 2);
    disc_stats ds;
    disc_get_stats(g_fb.d, &ds);
    CHECK(ds.queries == 0 && ds.rounds == 0); /* this browse only reads */
    CHECK(fb_end());
    return 0;
}

/* A socket that does not open is tried again every round, for a new interface and for one
 * whose address was replaced. */
static int disc_iface_open_retried(void)
{
    static const addr_list one = { { IF_("eth0", 2, 1) }, 1 },
                           two = { { IF_("eth0", 2, 9), IF_("eth1", 3, 2) }, 2 };
    CHECK(fb_open(&one, 0) == 1);
    fb_round(&one);
    g_open_fail = 1;
    fb_round(&two);
    fb_round(&two);
    CHECK(g_open_tries == 1 + 4 && open_now() == 0 && disc_nsocks(g_fb.d) == 1);
    g_open_fail = 0;
    fb_round(&two);
    CHECK(open_now() == 2 && disc_nsocks(g_fb.d) == 2);
    CHECK(opened_for(1, 9) && opened_for(2, 2) && disc_sock(g_fb.d, 0) == g_open[1].s);
    CHECK(fb_send(1, "a") == 0 && fb_send(2, "b") == 0);
    CHECK(g_fb.r.n == 2 && find(&g_fb.r, "a", "eth0") == 0 && find(&g_fb.r, "b", "eth1") == 1);
    CHECK(fb_end());
    return 0;
}

/* A browse has 16 sockets. Those of gone interfaces are kept for them, and one that finds no
 * room is not opened. */
static int disc_iface_sixteen(void)
{
    addr_list l = { .n = 18 };
    for (unsigned i = 0; i < 18; i++) {
        const plat_ifaddr e = IF_("", i + 2, (uint8_t)(i + 1));
        l.a[i] = e;
        snprintf(l.a[i].name, sizeof l.a[i].name, "if%u", i);
    }
    l.n = 15;
    CHECK(fb_open(&l, 0) == 15);
    fb_round(&l);
    CHECK(fb_send(3, "dev") == 0);
    l.n = 18;
    fb_round(&l);
    fb_round(&l);
    CHECK(disc_nsocks(g_fb.d) == 16 && g_open_tries == 16 && opened_for(15, 16));
    addr_list l2 = l; /* without the fourth */
    memmove(&l2.a[3], &l2.a[4], 14 * sizeof l2.a[0]);
    l2.n = 17;
    fb_round(&l2);
    CHECK(disc_nsocks(g_fb.d) == 16 && g_open_tries == 16 && open_now() == 15);
    fb_round(&l); /* it is back */
    CHECK(g_open_tries == 17 && open_now() == 16 && disc_sock(g_fb.d, 3) == g_open[16].s);
    CHECK(fb_send(16, "dev") == 0);
    CHECK(g_fb.r.n == 1);
    CHECK(fb_end());
    return 0;
}

/* A socket the application closed stays out of the browse: it is neither opened again nor
 * closed, until its interface's address is replaced. */
static int disc_iface_lost_socket(void)
{
    static const addr_list one = { { IF_("eth0", 2, 1) }, 1 }, other = { { IF_("eth0", 2, 9) }, 1 };
    CHECK(fb_open(&one, 0) == 1);
    fb_round(&one);
    __real_plat_sock_close(g_open[0].s);
    fb_round(&one);
    CHECK(disc_sock(g_fb.d, 0) == PLAT_BAD_SOCK);
    fb_round(&one);
    CHECK(g_open_tries == 1);
    fb_round(&other);
    CHECK(g_open_tries == 2 && !g_open[0].closed && disc_sock(g_fb.d, 0) == g_open[1].s);
    CHECK(fb_send(1, "dev") == 0);
    CHECK(g_fb.r.n == 1);
    disc_free(g_fb.d);
    CHECK(g_open[1].closed);
    return 0;
}

/* The address of a host that was seen before its interface's address was replaced is not used
 * after, and neither is a device that was only half known; another interface's hosts stay. */
static int disc_iface_old_hosts(void)
{
    static const addr_list one = { { IF_("eth0", 2, 1), IF_("eth1", 3, 2) }, 2 },
                           other = { { IF_("eth0", 2, 9), IF_("eth1", 3, 2) }, 2 };
    const char *txt[] = { "type=s1", NULL };
    const uint8_t new[4] = { 10, 88, 0, 9 };
    CHECK(fb_open(&one, 0) == 2);
    fb_round(&one);
    CHECK(fb_send(0, "dev") == 0 && fb_send(1, "dev") == 0);
    CHECK(g_fb.r.n == 2 && strcmp(g_fb.r.f[0].addr, "10.77.0.9") == 0);
    lsock l0 = { g_open[0].s, g_open[0].port };
    pkt h; /* all but the address of its host */
    pkt_init(&h);
    add_ptr(&h, S1, "half._sled_s1._udp.local");
    add_srv(&h, "half._sled_s1._udp.local", 9000, "other.local");
    add_txt(&h, "half._sled_s1._udp.local", txt);
    CHECK(send_pkt(&l0, &h) == 0);
    l0.port = g_open[1].port;
    CHECK(send_pkt(&l0, &h) == 0);
    fb_read();
    fb_round(&other);
    /* The same host under another instance name. */
    pkt p;
    for (int k = 0; k < 2; k++) {
        lsock l = { g_open[k ? 1 : 2].s, g_open[k ? 1 : 2].port };
        pkt_init(&p);
        add_ptr(&p, S1, "second._sled_s1._udp.local");
        add_srv(&p, "second._sled_s1._udp.local", 9000, "dev.local");
        add_txt(&p, "second._sled_s1._udp.local", txt);
        if (!k) add_a(&p, "dev.local", new);
        if (!k) add_a(&p, "other.local", new);
        CHECK(send_pkt(&l, &p) == 0);
        fb_read();
    }
    CHECK(g_fb.r.n == 4); /* "half" is not among them */
    pkt_init(&h);
    add_a(&h, "other.local", new);
    CHECK(send_pkt(&l0, &h) == 0);
    fb_read();
    CHECK(g_fb.r.n == 5 && find(&g_fb.r, "half", "eth1") == 4);
    CHECK(strcmp(g_fb.r.f[2].addr, "10.88.0.9") == 0 && strcmp(g_fb.r.f[2].ifname, "eth0") == 0);
    CHECK(strcmp(g_fb.r.f[3].addr, "10.77.0.9") == 0 && strcmp(g_fb.r.f[3].ifname, "eth1") == 0);
    CHECK(fb_end());
    return 0;
}

/* The round that opens a socket asks on it, and nothing more is asked about the unfinished
 * devices of an interface that is gone. */
static int disc_iface_queries(void)
{
    static const addr_list one = { { IF_("eth0", 2, 1) }, 1 }, none = { .n = 0 };
    CHECK(fb_open(&one, 1) == 1);
    fb_round(&one);
    lsock l = { g_open[0].s, g_open[0].port };
    pkt p;
    pkt_init(&p);
    add_ptr(&p, S1, "half._sled_s1._udp.local");
    CHECK(send_pkt(&l, &p) == 0);
    fb_read();
    disc_stats a, b;
    disc_get_stats(g_fb.d, &a);
    CHECK(a.rounds == 1 && a.followups == 1); /* for the name just seen */
    fb_round(&one);
    disc_get_stats(g_fb.d, &b);
    CHECK(b.rounds == 2 && b.followups == 2 && b.queries == a.queries + 2);
    fb_round(&none);
    disc_get_stats(g_fb.d, &a);
    CHECK(a.rounds == 3 && a.followups == 2 && a.queries == b.queries); /* nothing is asked on no socket */
    atomic_store(&plat_test_recv_errno, EBADF);
    disc_pump(g_fb.d, g_fb.now - 1);
    atomic_store(&plat_test_recv_errno, 0);
    CHECK(atomic_load(&plat_test_recv_injected) == 0); /* nor read */
#ifdef __linux__
    g_sent_on = -1;
#endif
    fb_round(&one);
    disc_get_stats(g_fb.d, &b);
    CHECK(b.rounds == 4 && b.followups == 2);
#ifdef __linux__
    CHECK(g_sent_on == (int)g_open[1].s); /* not at the next round */
#endif
    CHECK(fb_end());
    return 0;
}

typedef struct {
    const addr_list *next;
    sender           s;
    atomic_int       stop;
    int              sent;
} up_arg;

/* Replace the list, and answer on the second socket the browse opens, until told to stop. */
static void up_run(void *p)
{
    up_arg *a = p;
    usleep(300000);
    atomic_store(&g_addrs, (addr_list *)a->next);
    while (!atomic_load(&a->stop)) {
        usleep(20000);
        if (atomic_load(&g_nopen) < 2) continue;
        lsock l = { PLAT_BAD_SOCK, g_open[1].port };
        const uint8_t ip[4] = { 10, 77, 0, 9 };
        const char *txt[] = { "type=s1", NULL };
        pkt q;
        pkt_init(&q);
        add_device(&q, S1, "new", 9000, "new.local", ip, txt);
        if (send_via(&a->s, &l, &q) == 0) a->sent++;
    }
}

/* Through snc_discover: the I/O thread reads the socket that was opened during the browse,
 * reports on it once, and nothing after the browse has ended. */
static int disc_iface_up_in_loop(void)
{
    static const addr_list before = { { IF_("eth0", 2, 1) }, 1 },
                           after = { { IF_("eth0", 2, 1), IF_("eth1", 3, 2) }, 2 };
    static up_arg a;
    a.next = &after;
    a.s.s = plat_udp_open(); /* answers come from port 5353 */
    int one = 1;
    CHECK(a.s.s != PLAT_BAD_SOCK);
    if (setsockopt((int)a.s.s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) != 0 ||
        plat_udp_bind4(a.s.s, LO, 5353) != 0) {
        fprintf(stderr, "port 5353 not bindable on loopback: skipped\n");
        plat_sock_close(a.s.s);
        return 77;
    }
    snc_ctx *c = snc_ctx_new(NULL);
    CHECK(c);
    g_fake_open = 1;
    atomic_store(&g_addrs, (addr_list *)&before);
    plat_thread *t = plat_thread_start(up_run, &a);
    CHECK(t);
    static rec r;
    uint64_t t0 = plat_mono_ms();
    int rc = snc_discover(c, 2500, on_found, &r);
    uint64_t dt = plat_mono_ms() - t0;
    int n = r.n;
    CHECK(open_now() == 0); /* closed by the time the call returns */
    usleep(200000);
    atomic_store(&a.stop, 1);
    plat_thread_join(t);
    snc_ctx_free(c);
    plat_sock_close(a.s.s);
    CHECK(rc == SNC_OK && dt >= 2480 && dt < 5000);
    CHECK(a.sent > 3 && g_open_tries == 2);
    CHECK(n == 1 && r.n == 1 && find(&r, "new", "eth1") == 0);
    return 0;
}

#ifdef __linux__
/* How many datagrams from the from-th on went to socket s and asked for the PTR records of
 * the dotted name n (".local" added). */
static int asked(int from, plat_sock s, const char *n)
{
    uint8_t w[80];
    size_t wl = 0;
    char dn[64];
    snprintf(dn, sizeof dn, "%s.local", n);
    for (const char *p = dn; *p;) {
        size_t l = strcspn(p, ".");
        w[wl++] = (uint8_t)l;
        memcpy(w + wl, p, l);
        wl += l;
        p += l + (p[l] == '.');
    }
    memcpy(w + wl, "\0\0\x0c", 3);
    wl += 3;
    int k = 0;
    for (int i = from; i < atomic_load(&g_nsends); i++)
        k += g_sends[i].s == (int)s && has_bytes(g_sends[i].b, (long)g_sends[i].n, (const char *)w, wl);
    return k;
}

/* Claim 3: a type learnt from the enumeration is asked for from port 5353 in the round after it
 * is learnt, its own round 1, then in its rounds 3, 7 and so on, as goshieldnet browses each type
 * it learns from when it learns it. Behind a firewall that drops unicast, a device of a type only
 * the enumeration names (the reference board's _sled_s3) is then found within a 3 s browse. */
static char g_learnt[32]; /* type_asked: the type */
static int type_asked(snc_disc *d)
{
    for (size_t i = 0; i < disc_nsocks(d); i++)
        if (disc_sock(d, i) != PLAT_BAD_SOCK && asked(0, disc_sock(d, i), g_learnt)) return 1;
    return 0;
}

static int issue1_enum_learnt_from_5353(void)
{
    static mcast_peer pr;
    memset(&pr, 0, sizeof pr);
    unsigned idx = 0;
    int rc = mcast_peer_open(&pr, &idx);
    if (rc) return rc;
    static rec r;
    memset(&r, 0, sizeof r);
    char svc[48];
    size_t nm;
    snc_disc *d = count_open(&r, svc, &nm);
    CHECK(d);
    if (nm == 0) {
        disc_free(d);
        test_sock_close(pr.s);
        return 77;
    }
    disc_enumerate(d);
    snprintf(g_learnt, sizeof g_learnt, "_sled_q%d._udp", (int)(getpid() % 100000));
    char tl[40];
    snprintf(tl, sizeof tl, "%s.local", g_learnt);
    g_cname_n = 0; /* count datagrams naming the learnt type */
    for (const char *p = tl; *p;) {
        size_t l = strcspn(p, ".");
        g_cname[g_cname_n++] = (uint8_t)l;
        memcpy(g_cname + g_cname_n, p, l);
        g_cname_n += l;
        p += l + (p[l] == '.');
    }
    g_cname[g_cname_n++] = 0;
    disc_pump(d, 0);
    disc_pump(d, 1000); /* round 1: the enumeration from 5353 */
    static pkt q;
    pkt_init(&q);
    add_ptr(&q, ENUM, tl);
    pkt_done(&q);
    struct sockaddr_in group = { .sin_family = AF_INET, .sin_port = htons(5353) };
    group.sin_addr.s_addr = htonl(0xE00000FBu);
    atomic_store(&g_nsends, 0);
    atomic_store(&g_counted, 0);
    CHECK(sendto(pr.s, (const char *)q.b, (int)q.n, 0, (struct sockaddr *)&group, sizeof group) ==
          (long)q.n);
    int learnt = pump_until(d, 1001, type_asked); /* asked for at once, from the own port */
    int at_learn = atomic_load(&g_counted); /* the peer's answer named it, from 5353 */
    atomic_store(&g_counted, 0);
    disc_pump(d, 2000);
    int r1 = atomic_load(&g_counted);
    disc_pump(d, 3000);
    int r2 = atomic_load(&g_counted);
    disc_pump(d, 4000);
    int r3 = atomic_load(&g_counted);
    disc_free(d);
    g_cname_n = 0;
    test_sock_close(pr.s);
    CHECK(learnt);
    CHECK(at_learn == 1); /* and the browse not, until its next round */
    if (r1 != (int)nm || r2 != (int)nm || r3 != (int)(2 * nm))
        fprintf(stderr, "from 5353 by rounds 2, 3, 4: %d %d %d, %zu sockets\n", r1, r2, r3, nm);
    CHECK(r1 == (int)nm); /* issue 1: the learnt type waited for the browse's round 3 */
    CHECK(r2 == (int)nm);
    CHECK(r3 == (int)(2 * nm));
    return 0;
}

/* Every round asks every socket, one opened during the browse included, for the service types;
 * a type the enumeration names is asked for at once on the socket the answer came on, and
 * every one of DISC_ENUM_MAX is asked for each round. */
static int disc_enum_queries(void)
{
    static const addr_list before = { { IF_("eth0", 2, 1) }, 1 },
                           after = { { IF_("eth0", 2, 1), IF_("eth1", 3, 2) }, 2 };
    CHECK(fb_open(&before, 1) == 1);
    disc_enumerate(g_fb.d);
    atomic_store(&g_nsends, 0);
    fb_round(&before);
    CHECK(asked(0, g_open[0].s, "_services._dns-sd._udp") == 1 && asked(0, g_open[0].s, "_sled_s1._udp") == 1);
    int mark = atomic_load(&g_nsends);
    lsock l0 = { g_open[0].s, g_open[0].port };
    const char *s3[] = { "_sled_s3._udp.local" };
    CHECK(send_enum(&l0, s3, 1) == 0);
    fb_read(); /* no round */
    CHECK(asked(mark, g_open[0].s, "_sled_s3._udp") == 1);
    static char more[DISC_ENUM_MAX][32];
    const char *mp[DISC_ENUM_MAX];
    for (int i = 0; i < DISC_ENUM_MAX; i++) { /* one more than there is room for */
        snprintf(more[i], sizeof more[i], "_sled_e%02d._udp.local", i);
        mp[i] = more[i];
    }
    CHECK(send_enum(&l0, mp, DISC_ENUM_MAX) == 0);
    fb_read();
    mark = atomic_load(&g_nsends);
    fb_round(&after);
    CHECK(disc_nsocks(g_fb.d) == 2 && opened_for(1, 2));
    for (int s = 0; s < 2; s++) {
        CHECK(asked(mark, g_open[s].s, "_services._dns-sd._udp") == 1);
        CHECK(asked(mark, g_open[s].s, "_sled_s3._udp") == 1);
        CHECK(asked(mark, g_open[s].s, "_sled_e14._udp") == 1);
        CHECK(asked(mark, g_open[s].s, "_sled_e15._udp") == 0);
    }
    lsock l1 = { g_open[1].s, g_open[1].port };
    CHECK(send_typed(&l1, "_sled_s3._udp.local", "s3-new") == 0);
    fb_read();
    CHECK(g_fb.r.n == 1 && find(&g_fb.r, "s3-new", "eth1") == 0);
    CHECK(fb_end());
    return 0;
}
#endif

static void sixteen_emit(void *ud, const snc_found *f)
{
    (void)ud;
    (void)f;
}

/* A browse takes 16 sockets (one per interface). Nothing is asserted about a 17th. */
static int disc_sixteen_sockets(void)
{
    static const char *const svc[] = { "_sled_s1._udp" };
    snc_disc *d = disc_new(sixteen_emit, NULL, 0, 5353, svc, 1);
    CHECK(d);
    for (int i = 0; i < 16; i++) CHECK(disc_add_sock(d, PLAT_BAD_SOCK, "x", 0) == 0);
    CHECK(disc_nsocks(d) == 16);
    disc_free(d);
    return 0;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "disc_parse_txt", disc_parse_txt },
        { "disc_instance_verbatim", disc_instance_verbatim },
        { "issue3_goodbye_not_reported", issue3_goodbye_not_reported },
        { "issue3_goodbye_a_not_completing", issue3_goodbye_a_not_completing },
        { "issue3_goodbye_srv_not_completing", issue3_goodbye_srv_not_completing },
        { "issue3_goodbye_txt_not_completing", issue3_goodbye_txt_not_completing },
        { "issue3_live_beside_goodbye", issue3_live_beside_goodbye },
        { "disc_service_filter", disc_service_filter },
        { "disc_custom_services", disc_custom_services },
        { "disc_services_args", disc_services_args },
        { "disc_enum_family", disc_enum_family },
        { "disc_enum_other_types", disc_enum_other_types },
        { "disc_enum_bounded", disc_enum_bounded },
        { "disc_enum_silent", disc_enum_silent },
        { "disc_per_interface", disc_per_interface },
        { "disc_record_order", disc_record_order },
        { "disc_deadlk_in_callback", disc_deadlk_in_callback },
        { "disc_busy", disc_busy },
        { "disc_compressed_single_packet", disc_compressed_single_packet },
        { "disc_junk_a_records", disc_junk_a_records },
        { "disc_many_devices", disc_many_devices },
        { "disc_table_eviction", disc_table_eviction },
        { "disc_wrong_source_port", disc_wrong_source_port },
        { "disc_oversize_datagram", disc_oversize_datagram },
        { "disc_real_iface_roundtrip", disc_real_iface_roundtrip },
        { "disc_flood_bounded", disc_flood_bounded },
        { "disc_flood_other_iface", disc_flood_other_iface },
        { "disc_followup_shares", disc_followup_shares },
        { "disc_host_eviction_bounded", disc_host_eviction_bounded },
        { "disc_shared_target_bounded", disc_shared_target_bounded },
        { "disc_collision_bounded", disc_collision_bounded },
        { "disc_empty_srv_target", disc_empty_srv_target },
        { "disc_host_table_admits", disc_host_table_admits },
        { "disc_reask_rotates", disc_reask_rotates },
        { "disc_off_link_source", disc_off_link_source },
        { "disc_off_link_per_interface", disc_off_link_per_interface },
        { "disc_off_link_by_index", disc_off_link_by_index },
        { "disc_off_link_by_name", disc_off_link_by_name },
        { "disc_addr_change", disc_addr_change },
        { "disc_addr_unread", disc_addr_unread },
        { "disc_ports_exclusive", disc_ports_exclusive },
        { "disc_name_limits", disc_name_limits },
        { "disc_name_limits_everywhere", disc_name_limits_everywhere },
        { "disc_queries_well_formed", disc_queries_well_formed },
        { "disc_sixteen_sockets", disc_sixteen_sockets },
        { "disc_iface_up", disc_iface_up },
        { "disc_iface_first_addr", disc_iface_first_addr },
        { "disc_iface_addr_replaced", disc_iface_addr_replaced },
        { "disc_iface_no_repeat", disc_iface_no_repeat },
        { "disc_iface_renamed", disc_iface_renamed },
        { "disc_iface_none", disc_iface_none },
        { "disc_iface_no_churn", disc_iface_no_churn },
        { "disc_iface_open_retried", disc_iface_open_retried },
        { "disc_iface_sixteen", disc_iface_sixteen },
        { "disc_iface_lost_socket", disc_iface_lost_socket },
        { "disc_iface_old_hosts", disc_iface_old_hosts },
        { "disc_iface_queries", disc_iface_queries },
        { "disc_iface_up_in_loop", disc_iface_up_in_loop },
#ifdef __linux__
        { "issue1_multicast_only_answer", issue1_multicast_only_answer },
        { "issue1_queries_from_5353", issue1_queries_from_5353 },
        { "issue1_5353_backoff", issue1_5353_backoff },
        { "issue1_5353_reopened", issue1_5353_reopened },
        { "issue1_own_socket_failed", issue1_own_socket_failed },
        { "issue1_followup_own_port", issue1_followup_own_port },
        { "issue1_enum_learnt_from_5353", issue1_enum_learnt_from_5353 },
        { "issue1_unicast_5353_untouched", issue1_unicast_5353_untouched },
        { "disc_asks_for_missing_address", disc_asks_for_missing_address },
        { "disc_enum_queries", disc_enum_queries },
#endif
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
