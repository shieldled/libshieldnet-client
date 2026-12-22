/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "disc.h"

#include "mdns.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SOCKS   16
#define MAX_ENTRIES 512 /* device x interface pairs per browse */
#define MAX_HOSTS   512
#define PKT_MAX     9000 /* the largest mDNS message */
#define QBUF_MAX    2048 /* outgoing queries: never the buffer a packet is being parsed in */
#define NAME_MAX_   256
#define ROUND_MS    1000
#define READ_BATCH  16
#define REC_BUDGET   DISC_REC_BUDGET /* the budgets: disc.h */
#define NEW_MAX      DISC_NEW_MAX
#define ROTATE_MAX   DISC_ROTATE_MAX
#define EVICT_PROBES DISC_EVICT_PROBES
#define CMP_BUDGET   DISC_CMP_BUDGET
#define CMP_HARD     DISC_CMP_HARD

#ifdef SNC_TESTING
#define DISC_COUNT(x) (x)
#else
#define DISC_COUNT(x) ((void)0)
#endif


typedef struct {
    int      used;
    int      sock;          /* index into so[] */
    char     fqn[NAME_MAX_]; /* the PTR target, as extracted: "<instance>.<service>.local." */
    uint32_t fqn_h, host_h; /* name_hash of fqn and host */
    char     service[32];   /* "_sled_s1._udp" */
    char     instance[64];
    int      have_srv, have_txt, emitted;
    char     host[NAME_MAX_];
    uint16_t port;
    char     label[64], caps[256];
} entry;

typedef struct {
    int     used;
    int     sock;
    char    name[NAME_MAX_];
    uint32_t name_h;
    uint8_t ip[4];
} host_rec;

struct snc_disc {
    disc_emit_fn emit;
    void        *ud;
    int          send_queries;
    uint16_t     src_port;  /* responses from any other source port are dropped */
    char         services[DISC_SERVICES_MAX + DISC_ENUM_MAX][DISC_SERVICE_LEN]; /* browsed for: "_x._udp" */
    size_t       nservices;
    int          enumerate; /* disc_enumerate */
    size_t       nenum;     /* services learnt from the enumeration, at the end of services[] */
    unsigned     learnt[DISC_SERVICES_MAX + DISC_ENUM_MAX]; /* the round each of services[] counts from */
    unsigned     nround;    /* rounds asked so far */
    int          pass;      /* 0: every record but A; 1: A records (see handle_packet) */
    struct {
        plat_sock s;
        plat_sock m;       /* on port 5353 (plat_mdns_member_open), or PLAT_BAD_SOCK */
        unsigned  mfrom;   /* the round m opened in */
        char      ifname[64];
        unsigned  ifindex; /* 0: told by ifname */
        uint8_t   ip[4];   /* the address s was opened for */
        int       own;
        int       open;    /* 0: the interface or its address is gone, or it would not open */
    } so[MAX_SOCKS];
    size_t   nso;
    int      follow;       /* so[] follows the host's interfaces */
    plat_ifaddr *addrs;    /* this host's addresses, read every round */
    size_t   naddrs;
    uint64_t next_round;
    unsigned q_new;   /* NEW_MAX budget left this round */
    unsigned q_rot;   /* ROTATE_MAX budget left this round */
    size_t   q_next;  /* entry the next round re-queries from */
    size_t   evict_next;
    unsigned recs;    /* record visits this disc_pump */
    unsigned cmps;    /* full name comparisons this disc_pump */
    size_t   sock_next; /* the socket the next disc_pump reads first */
#ifdef SNC_TESTING
    disc_stats st;
#endif
    uint8_t *buf;  /* the packet being parsed */
    uint8_t *qbuf; /* queries are built here */
    entry    ent[MAX_ENTRIES];
    host_rec hosts[MAX_HOSTS];
};

/* ---- small string helpers -------------------------------------------- */

static int lc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

static int ieq_n(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (lc((unsigned char)a[i]) != lc((unsigned char)b[i])) return 0;
    return 1;
}

static int ieq(const char *a, const char *b) { return strlen(a) == strlen(b) && ieq_n(a, b, strlen(a)); }

/* A full name comparison, counted against the pump's budget. */
static int name_eq(snc_disc *d, const char *a, const char *b)
{
    d->cmps++;
    DISC_COUNT(d->st.name_compares++);
    return ieq(a, b);
}

/* FNV-1a over the case-folded name: a cheap pre-check before ieq, not a bound (it is
 * unkeyed, so names can be made to collide; CMP_BUDGET is the bound). */
static uint32_t name_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) h = (h ^ (uint32_t)lc((unsigned char)*s)) * 16777619u;
    return h;
}

/* Copy an mdns_string_t into a NUL-terminated buffer. */
static void str_copy(char *dst, size_t cap, mdns_string_t s)
{
    size_t n = s.length < cap - 1 ? s.length : cap - 1;
    if (n) memcpy(dst, s.str, n);
    dst[n] = 0;
}

/* A name within RFC 1035 3.1's limits: labels of at most 63 octets, 255 octets in all. The
 * parser takes any length octet below 0xC0, and a name longer than NAME_MAX_ would be cut. */
static int name_ok(const void *data, size_t size, size_t off)
{
    size_t total = 1;
    for (;;) {
        mdns_string_pair_t s = mdns_get_next_substring(data, size, off);
        if (s.offset == MDNS_INVALID_POS || s.length > 63) return 0;
        if (!s.length) return 1;
        total += 1 + s.length;
        if (total > 255) return 0;
        off = s.offset + s.length;
    }
}

/* Whether a query can carry the l octets of a stored name: it is encoded split at every dot,
 * so one with nothing between two dots (a label of the answer held them) would end early. */
static int name_sendable(const char *n, size_t l)
{
    for (size_t i = 0; i < l; i++)
        if (n[i] == '.' && (i == 0 || n[i - 1] == '.')) return 0;
    return l > 0;
}

/* The service name a record name ends in, without ".local" and a trailing dot: "x._sled_s1._udp.local."
 * or "_sled_s1._udp.local." gives its "_sled_s1._udp" part. NULL when it does not end in ".local". */
static int strip_local(const char *n, size_t *len)
{
    size_t l = strlen(n);
    if (l && n[l - 1] == '.') l--;
    if (l < 6 || !ieq_n(n + l - 6, ".local", 6)) return 0;
    *len = l - 6;
    return 1;
}

/* The filter: is this record name one of the service types we browse for? */
static int is_our_service(const snc_disc *d, const char *name)
{
    size_t l;
    if (!strip_local(name, &l)) return 0;
    for (size_t i = 0; i < d->nservices; i++)
        if (l == strlen(d->services[i]) && ieq_n(name, d->services[i], l)) return 1;
    return 0;
}

/* RFC 6763 9: the name whose PTR records are the service types on the link. */
static const char k_enum_svc[] = "_services._dns-sd._udp";

static int is_enum_name(const char *name)
{
    size_t l;
    return strip_local(name, &l) && l == sizeof k_enum_svc - 1 && ieq_n(name, k_enum_svc, l);
}

/* A ShieldLED type (sled 8): the l octets at n are "_sled_<family>._udp", the family 1 to 10
 * letters and digits, in any case. Written to out (DISC_SERVICE_LEN) in lowercase. */
static int family_type(const char *n, size_t l, char *out)
{
    if (l < 6 + 1 + 5 || l > 6 + 10 + 5 || !ieq_n(n, "_sled_", 6) || !ieq_n(n + l - 5, "._udp", 5))
        return 0;
    for (size_t i = 6; i < l - 5; i++) {
        int c = lc((unsigned char)n[i]);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return 0;
    }
    for (size_t i = 0; i < l; i++) out[i] = (char)lc((unsigned char)n[i]);
    out[l] = 0;
    return 1;
}

/* ---- sockets ---------------------------------------------------------- */

snc_disc *disc_new(disc_emit_fn emit, void *ud, int send_queries, uint16_t src_port,
                   const char *const *services, size_t nservices)
{
    if (nservices == 0 || nservices > DISC_SERVICES_MAX) return NULL;
    for (size_t i = 0; i < nservices; i++)
        if (!services[i] || strlen(services[i]) >= DISC_SERVICE_LEN) return NULL;
    snc_disc *d = calloc(1, sizeof *d);
    if (!d) return NULL;
    for (size_t i = 0; i < nservices; i++)
        memcpy(d->services[i], services[i], strlen(services[i]) + 1);
    d->nservices = nservices;
    d->buf = malloc(PKT_MAX);
    d->qbuf = malloc(QBUF_MAX);
    if (!d->buf || !d->qbuf) {
        free(d->buf);
        free(d->qbuf);
        free(d);
        return NULL;
    }
    d->src_port = src_port;
    d->emit = emit;
    d->ud = ud;
    d->send_queries = send_queries;
    return d;
}

void disc_enumerate(snc_disc *d) { d->enumerate = 1; }

void disc_free(snc_disc *d)
{
    if (!d) return;
    for (size_t i = 0; i < d->nso; i++)
        if (d->so[i].own) {
            plat_sock_close(d->so[i].s);
            plat_sock_close(d->so[i].m);
        }
    free(d->addrs);
    free(d->buf);
    free(d->qbuf);
    free(d);
}

int disc_add_sock(snc_disc *d, plat_sock s, const char *ifname, int own)
{
    if (d->nso >= MAX_SOCKS) return -1;
    d->so[d->nso].s = s;
    d->so[d->nso].m = PLAT_BAD_SOCK;
    d->so[d->nso].own = own;
    snprintf(d->so[d->nso].ifname, sizeof d->so[d->nso].ifname, "%s", ifname);
    d->nso++;
    return 0;
}

/* Whether this interface is slot j's: the same index, or name when either has no index. */
static int same_iface(const snc_disc *d, size_t j, unsigned index, const char *name)
{
    return index && d->so[j].ifindex ? d->so[j].ifindex == index : strcmp(d->so[j].ifname, name) == 0;
}

/* The same interface name, whatever the alias label after it (eth0:1). */
static int same_name(const char *a, const char *b)
{
    size_t n = strcspn(a, ":");
    return strcspn(b, ":") == n && strncmp(a, b, n) == 0;
}

/* An interface's slot: the open one, else the one it had, which its name tells (one made anew has
 * another index, and one of another name may get the index), else the next free one; MAX_SOCKS
 * when there is none. A slot is part of an entry's identity: it is not given to another
 * interface, so what was reported on it stays reported. */
static size_t slot_for(const snc_disc *d, const plat_iface *f)
{
    for (size_t j = 0; j < d->nso; j++)
        if (d->so[j].open && same_iface(d, j, f->index, f->name)) return j;
    for (size_t j = 0; j < d->nso; j++)
        if (!d->so[j].open && same_name(d->so[j].ifname, f->name)) return j;
    return d->nso;
}

/* Close the sockets whose address is no longer its interface's, and open one for each interface
 * that has none. One that does not open is tried again next time. */
static void follow_ifaces(snc_disc *d)
{
    for (size_t j = 0; j < d->nso; j++) {
        if (!d->so[j].open) continue;
        const plat_ifaddr *a = d->addrs, *end = a + d->naddrs;
        while (a < end && !(plat_mdns_usable(a->flags) && same_iface(d, j, a->index, a->name) &&
                            memcmp(a->ip, d->so[j].ip, 4) == 0))
            a++;
        if (a < end) { /* renamed, perhaps */
            snprintf(d->so[j].ifname, sizeof d->so[j].ifname, "%s", a->name);
            if (a->index) d->so[j].ifindex = a->index;
            if (d->so[j].m == PLAT_BAD_SOCK) { /* again */
                d->so[j].m = plat_mdns_member_open(d->so[j].ip);
                d->so[j].mfrom = d->nround;
            }
            continue;
        }
        plat_sock_close(d->so[j].s);
        plat_sock_close(d->so[j].m);
        d->so[j].s = PLAT_BAD_SOCK;
        d->so[j].m = PLAT_BAD_SOCK;
        d->so[j].open = 0;
        /* What is half known was another link's, perhaps. */
        for (size_t i = 0; i < MAX_HOSTS; i++)
            if (d->hosts[i].sock == (int)j) d->hosts[i].used = 0;
        for (size_t i = 0; i < MAX_ENTRIES; i++)
            if (d->ent[i].sock == (int)j && !d->ent[i].emitted) d->ent[i].used = 0;
    }
    plat_iface *ifs = calloc(d->naddrs + 1, sizeof *ifs);
    size_t n = ifs ? plat_mdns_select(d->addrs, d->naddrs, ifs) : 0;
    for (size_t i = 0; i < n; i++) {
        size_t j = slot_for(d, &ifs[i]);
        if (j == MAX_SOCKS || (j < d->nso && d->so[j].open)) continue;
        plat_sock s = plat_mdns_open(ifs[i].ip); /* unicast replies come back to its port */
        if (s == PLAT_BAD_SOCK) continue;
        if (j == d->nso) d->nso++;
        d->so[j].s = s;
        /* Its questions are answered by multicast, which a host firewall lets in where it
         * drops the unicast answers to s; without it, s alone. */
        d->so[j].m = plat_mdns_member_open(ifs[i].ip);
        d->so[j].mfrom = d->nround;
        d->so[j].own = 1;
        d->so[j].open = 1;
        d->so[j].ifindex = ifs[i].index;
        memcpy(d->so[j].ip, ifs[i].ip, 4);
        snprintf(d->so[j].ifname, sizeof d->so[j].ifname, "%s", ifs[i].name);
    }
    free(ifs);
}

/* Read this host's addresses. When they cannot be read, the last ones stand. */
static void read_addrs(snc_disc *d)
{
    size_t n;
    plat_ifaddr *a = plat_ifaddrs(&n);
    if (!a) return;
    free(d->addrs);
    d->addrs = a;
    d->naddrs = n;
    if (d->follow) follow_ifaces(d);
}

int disc_open_ifaces(snc_disc *d)
{
    d->follow = 1;
    read_addrs(d);
    return (int)d->nso;
}

size_t disc_nsocks(const snc_disc *d) { return d->nso; }
#ifdef SNC_TESTING
void disc_get_stats(const snc_disc *d, disc_stats *out) { *out = d->st; }
#endif
/* PLAT_BAD_SOCK once disc_pump has found the socket unusable or its interface gone. */
plat_sock disc_sock(const snc_disc *d, size_t i) { return d->so[i].s; }
/* The slot's socket on port 5353, PLAT_BAD_SOCK when it has none. */
plat_sock disc_member_sock(const snc_disc *d, size_t i) { return d->so[i].m; }

/* ---- queries ---------------------------------------------------------- */

#define FROM_OWN 1 /* the slot's own port, answered by unicast */
#define FROM_M   2 /* port 5353, answered by multicast (round_queries) */

static void send_q(snc_disc *d, size_t isock, const mdns_query_t *q, size_t count, int from)
{
    int sent = 0;
    if ((from & FROM_OWN) && d->so[isock].s != PLAT_BAD_SOCK) {
        (void)mdns_multiquery_send((int)d->so[isock].s, q, count, d->qbuf, QBUF_MAX, 0);
        sent = 1;
    }
    if ((from & FROM_M) && d->so[isock].m != PLAT_BAD_SOCK) {
        (void)mdns_multiquery_send((int)d->so[isock].m, q, count, d->qbuf, QBUF_MAX, 0);
        sent = 1;
    }
    if (sent) DISC_COUNT(d->st.queries++);
}

static void send_names(snc_disc *d, size_t isock, mdns_record_type_t type, const char *const *names,
                       const size_t *lens, size_t count, int from)
{
    mdns_query_t q[8];
    if (count > 8) count = 8;
    for (size_t i = 0; i < count; i++) {
        q[i].type = type;
        q[i].name = names[i];
        q[i].length = lens[i];
    }
    for (size_t i = 0; i < count; i++)
        if (lens[i] == 0) DISC_COUNT(d->st.empty_names++);
    send_q(d, isock, q, count, from);
}

/* One follow-up datagram, if what is left of this budget allows. */
static int budget_take(unsigned *left)
{
    if (!*left) return 0;
    (*left)--;
    return 1;
}

/* Ask for what an incomplete entry is missing, from the budget left. Names are sent without
 * the trailing dot. */
static void followup(snc_disc *d, const entry *e, unsigned *left)
{
    if (!d->send_queries || e->emitted) return;
    size_t l = strlen(e->fqn);
    if (l && e->fqn[l - 1] == '.') l--;
    if ((!e->have_srv || !e->have_txt) && name_sendable(e->fqn, l) && budget_take(left)) {
        const char *nm[2] = { e->fqn, e->fqn };
        size_t ln[2] = { l, l };
        mdns_query_t q[2] = { { MDNS_RECORDTYPE_SRV, nm[0], ln[0] }, { MDNS_RECORDTYPE_TXT, nm[1], ln[1] } };
        DISC_COUNT(d->st.followups++);
        send_q(d, (size_t)e->sock, q, 2, FROM_OWN);
    }
    l = strlen(e->host);
    if (l && e->host[l - 1] == '.') l--;
    if (e->have_srv && name_sendable(e->host, l) && budget_take(left)) {
        const char *nm = e->host;
        DISC_COUNT(d->st.followups++);
        send_names(d, (size_t)e->sock, MDNS_RECORDTYPE_A, &nm, &l, 1, FROM_OWN);
    }
}

#define QNAMES_MAX (1 + DISC_SERVICES_MAX + DISC_ENUM_MAX)

/* Round r of a question, counted from 0, goes out from port 5353 too: a querier there asks
 * again at intervals that at least double (RFC 6762 5.2). */
static int from_m_in(unsigned r) { return r && ((r + 1) & r) == 0; }

/* Every round's PTR questions go out from the slot's own port. Each also goes out from port
 * 5353 in its rounds 1, 3, 7, 15 and so on, counted from the later of the round its type was
 * learnt in (0 for those asked for from the start) and the round the slot's 5353 socket opened
 * in, as goshieldnet browses each type from when it learns it. Follow-ups go out from the own
 * port only: a device puts its SRV, TXT and A records in its PTR answer (RFC 6763 12.1). */
static void round_queries(snc_disc *d)
{
    unsigned now = d->nround++;
    static const char enum_q[] = "_services._dns-sd._udp.local";
    char names[QNAMES_MAX][DISC_SERVICE_LEN + 6];
    const char *p[QNAMES_MAX];
    size_t ln[QNAMES_MAX], n = 0;
    unsigned from[QNAMES_MAX];
    if (d->enumerate) {
        p[n] = enum_q;
        from[n] = 0;
        ln[n++] = sizeof enum_q - 1;
    }
    for (size_t i = 0; i < d->nservices; i++, n++) {
        ln[n] = (size_t)snprintf(names[n], sizeof names[n], "%s.local", d->services[i]);
        p[n] = names[n];
        from[n] = d->learnt[i];
    }
    for (size_t s = 0; s < d->nso; s++) {
        for (size_t k = 0; k < n && d->so[s].s != PLAT_BAD_SOCK; k += 8) /* 8 questions a datagram */
            send_names(d, s, MDNS_RECORDTYPE_PTR, p + k, ln + k, n - k, FROM_OWN);
        if (d->so[s].m == PLAT_BAD_SOCK) continue;
        const char *pm[QNAMES_MAX];
        size_t lm[QNAMES_MAX], nm = 0;
        for (size_t k = 0; k < n; k++) {
            unsigned f = from[k] > d->so[s].mfrom ? from[k] : d->so[s].mfrom;
            if (!from_m_in(now - f)) continue;
            pm[nm] = p[k];
            lm[nm++] = ln[k];
        }
        for (size_t k = 0; k < nm; k += 8)
            send_names(d, s, MDNS_RECORDTYPE_PTR, pm + k, lm + k, nm - k, FROM_M);
    }
    /* Re-ask from where the last round stopped, from the round's own budget: names that
     * turn up meanwhile have theirs (q_new), so neither can starve the other. */
#ifdef SNC_TESTING
    unsigned f0 = d->st.followups;
#endif
    size_t start = d->q_next;
    for (size_t k = 0; k < MAX_ENTRIES && d->q_rot; k++) {
        size_t i = (start + k) % MAX_ENTRIES;
        if (d->ent[i].used) followup(d, &d->ent[i], &d->q_rot);
        d->q_next = (i + 1) % MAX_ENTRIES;
    }
    DISC_COUNT(d->st.rotated += d->st.followups - f0);
}

/* ---- records ---------------------------------------------------------- */

static host_rec *host_find(snc_disc *d, int sock, const char *name, uint32_t hn)
{
    for (size_t i = 0; i < MAX_HOSTS; i++)
        if (d->hosts[i].used && d->hosts[i].sock == sock && d->hosts[i].name_h == hn && name_eq(d, d->hosts[i].name, name))
            return &d->hosts[i];
    return NULL;
}

/* Does an unfinished entry on this socket have this SRV target? */
static int host_wanted(snc_disc *d, int sock, const char *name, uint32_t hn)
{
    DISC_COUNT(d->st.wanted_calls++);
    for (size_t i = 0; i < MAX_ENTRIES; i++) {
        const entry *e = &d->ent[i];
        if (e->used && !e->emitted && e->have_srv && e->sock == sock && e->host_h == hn && name_eq(d, e->host, name)) return 1;
    }
    return 0;
}

static void emit_entry(snc_disc *d, entry *e, const host_rec *h)
{
    snc_found f;
    memset(&f, 0, sizeof f);
    snprintf(f.instance, sizeof f.instance, "%s", e->instance);
    snprintf(f.host, sizeof f.host, "%s", e->host);
    if (f.host[0] && f.host[strlen(f.host) - 1] == '.') f.host[strlen(f.host) - 1] = 0;
    snprintf(f.addr, sizeof f.addr, "%u.%u.%u.%u", h->ip[0], h->ip[1], h->ip[2], h->ip[3]);
    f.port = e->port;
    snprintf(f.service, sizeof f.service, "%s", e->service);
    snprintf(f.label, sizeof f.label, "%s", e->label);
    snprintf(f.caps, sizeof f.caps, "%s", e->caps);
    snprintf(f.ifname, sizeof f.ifname, "%s", d->so[e->sock].ifname);
    e->emitted = 1;
    d->emit(d->ud, &f);
}

static void try_emit(snc_disc *d, entry *e)
{
    if (e->emitted || !e->have_srv || !e->have_txt) return;
    host_rec *h = host_find(d, e->sock, e->host, e->host_h);
    if (h) emit_entry(d, e, h);
}

static entry *entry_find(snc_disc *d, int sock, const char *fqn)
{
    uint32_t hn = name_hash(fqn);
    for (size_t i = 0; i < MAX_ENTRIES; i++)
        if (d->ent[i].used && d->ent[i].sock == sock && d->ent[i].fqn_h == hn && name_eq(d, d->ent[i].fqn, fqn))
            return &d->ent[i];
    return NULL;
}

/* An enumeration answer: target is a service type on the link, "<type>.local". A ShieldLED
 * type not yet browsed is added while there is room, and asked for at once on this socket. */
static void on_enum(snc_disc *d, int sock, const char *target)
{
    char t[DISC_SERVICE_LEN];
    size_t l;
    if (!strip_local(target, &l) || !family_type(target, l, t)) return;
    for (size_t i = 0; i < d->nservices; i++)
        if (ieq(d->services[i], t)) return;
    if (d->nenum >= DISC_ENUM_MAX) return;
    d->learnt[d->nservices] = d->nround ? d->nround - 1 : 0; /* the round now ending, its 0 */
    memcpy(d->services[d->nservices++], t, l + 1);
    d->nenum++;
    if (d->send_queries && budget_take(&d->q_new)) {
        char q[DISC_SERVICE_LEN + 6];
        const char *qp = q;
        size_t ql = (size_t)snprintf(q, sizeof q, "%s.local", t);
        send_names(d, (size_t)sock, MDNS_RECORDTYPE_PTR, &qp, &ql, 1, FROM_OWN);
    }
}

static void on_ptr(snc_disc *d, int sock, const char *rname, const char *target)
{
    if (d->enumerate && is_enum_name(rname)) {
        on_enum(d, sock, target);
        return;
    }
    /* The PTR name is the service type; the target is "<instance>.<service type>". */
    if (!is_our_service(d, rname)) return;
    size_t rl = strlen(rname), tl = strlen(target), sl;
    if (!strip_local(rname, &sl)) return;
    if (tl <= rl + 1 || target[tl - rl - 1] != '.' || !ieq_n(target + tl - rl, rname, rl)) return;
    size_t il = tl - rl - 1; /* the instance, verbatim: the target minus "." + service */
    if (il == 0 || il >= sizeof ((entry *)0)->instance || sl >= sizeof ((entry *)0)->service) return;
    if (entry_find(d, sock, target)) return;
    entry *e = NULL;
    for (size_t i = 0; i < MAX_ENTRIES && !e; i++)
        if (!d->ent[i].used) e = &d->ent[i];
    /* Full: an unfinished entry goes before a new one is refused (an emitted one must stay,
     * or its device would be reported again). Prefer one that never got an SRV. */
    for (size_t i = 0; i < MAX_ENTRIES && !e; i++)
        if (d->ent[i].used && !d->ent[i].emitted && !d->ent[i].have_srv) e = &d->ent[i];
    for (size_t i = 0; i < MAX_ENTRIES && !e; i++)
        if (d->ent[i].used && !d->ent[i].emitted) e = &d->ent[i];
    if (e) {
        memset(e, 0, sizeof *e);
        e->used = 1;
        e->sock = sock;
        snprintf(e->fqn, sizeof e->fqn, "%s", target);
        e->fqn_h = name_hash(e->fqn);
        memcpy(e->service, rname, sl);
        memcpy(e->instance, target, il);
        followup(d, e, &d->q_new);
    }
}

static int rec_cb(int sock, const struct sockaddr *from, size_t addrlen, mdns_entry_type_t entry_type,
                  uint16_t query_id, uint16_t rtype, uint16_t rclass, uint32_t ttl, const void *data,
                  size_t size, size_t name_offset, size_t name_length, size_t record_offset,
                  size_t record_length, void *user_data)
{
    (void)from; (void)addrlen; (void)entry_type; (void)query_id; (void)rclass;
    (void)name_length;
    snc_disc *d = user_data;
    if (d->cmps >= CMP_HARD) return 1; /* stop parsing this datagram */
    d->recs++;
    if (ttl == 0) return 0; /* a goodbye: the record is withdrawn (RFC 6762 10.1) */
    if ((rtype == MDNS_RECORDTYPE_A) != (d->pass == 1)) return 0;
    if (!name_ok(data, size, name_offset)) return 0;
    char nbuf[NAME_MAX_], tbuf[NAME_MAX_], name[NAME_MAX_];
    size_t off = name_offset;
    str_copy(name, sizeof name, mdns_string_extract(data, size, &off, nbuf, sizeof nbuf));

    if (rtype == MDNS_RECORDTYPE_PTR) {
        if (!name_ok(data, size, record_offset)) return 0;
        char target[NAME_MAX_];
        str_copy(target, sizeof target,
                 mdns_record_parse_ptr(data, size, record_offset, record_length, tbuf, sizeof tbuf));
        on_ptr(d, sock, name, target);
    } else if (rtype == MDNS_RECORDTYPE_SRV) {
        entry *e = entry_find(d, sock, name);
        if (!e || !name_ok(data, size, record_offset + 6)) return 0;
        mdns_record_srv_t srv =
            mdns_record_parse_srv(data, size, record_offset, record_length, tbuf, sizeof tbuf);
        if (!srv.name.length) return 0;
        str_copy(e->host, sizeof e->host, srv.name);
        e->host_h = name_hash(e->host);
        e->port = srv.port;
        if (!e->have_srv) {
            e->have_srv = 1;
            followup(d, e, &d->q_new);
        }
        try_emit(d, e);
    } else if (rtype == MDNS_RECORDTYPE_TXT) {
        entry *e = entry_find(d, sock, name);
        if (!e) return 0;
        mdns_record_txt_t txt[16];
        size_t n = mdns_record_parse_txt(data, size, record_offset, record_length, txt, 16);
        for (size_t i = 0; i < n; i++) {
            if (txt[i].key.length == 5 && ieq_n(txt[i].key.str, "label", 5))
                str_copy(e->label, sizeof e->label, txt[i].value);
            else if (txt[i].key.length == 4 && ieq_n(txt[i].key.str, "caps", 4))
                str_copy(e->caps, sizeof e->caps, txt[i].value);
        }
        e->have_txt = 1;
        try_emit(d, e);
    } else if (rtype == MDNS_RECORDTYPE_A) {
        struct sockaddr_in a;
        mdns_record_parse_a(data, size, record_offset, record_length, &a);
        if (a.sin_addr.s_addr == 0) return 0;
        /* Only a name some unfinished entry's SRV points at is kept; any other A record
         * (and this runs after every SRV of the packet) takes no slot. */
        uint32_t hn = name_hash(name);
        if (!host_wanted(d, sock, name, hn)) return 0;
        host_rec *h = host_find(d, sock, name, hn);
        int fresh = !h;
        if (!h) {
            for (size_t i = 0; i < MAX_HOSTS && !h; i++)
                if (!d->hosts[i].used) h = &d->hosts[i];
            /* Full: drop a host no unfinished entry needs, among the next EVICT_PROBES. */
            for (size_t k = 0; k < EVICT_PROBES && !h; k++) {
                host_rec *c = &d->hosts[d->evict_next];
                d->evict_next = (d->evict_next + 1) % MAX_HOSTS;
                if (!host_wanted(d, c->sock, c->name, c->name_h)) h = c;
            }
            if (!h) return 0;
            memset(h, 0, sizeof *h);
            h->used = 1;
            h->sock = sock;
            snprintf(h->name, sizeof h->name, "%s", name);
            h->name_h = hn;
        }
        memcpy(h->ip, &a.sin_addr, 4);
        /* Only a new host can complete an entry: one already known was looked up when each
         * entry's SRV or TXT came (try_emit). */
        for (size_t i = 0; fresh && i < MAX_ENTRIES; i++)
            if (d->ent[i].used && d->ent[i].sock == sock && d->ent[i].host_h == hn && name_eq(d, d->ent[i].host, name))
                try_emit(d, &d->ent[i]);
    }
    return 0;
}

/* One datagram. Only responses (QR set) are read: our own queries come back on the
 * multicast loopback. */
static void handle_packet(snc_disc *d, int sock, const uint8_t *buf, size_t len)
{
    if (len < 12) return;
    const uint16_t *h = (const uint16_t *)(const void *)buf;
    uint16_t flags = mdns_ntohs(h + 1), qd = mdns_ntohs(h + 2), an = mdns_ntohs(h + 3),
             ns = mdns_ntohs(h + 4), ar = mdns_ntohs(h + 5);
    if (!(flags & 0x8000)) return;
    size_t off = 12;
    for (unsigned i = 0; i < qd; i++) {
        if (!mdns_string_skip(buf, len, &off) || off + 4 > len) return;
        off += 4;
    }
    static const mdns_entry_type_t types[3] = { MDNS_ENTRYTYPE_ANSWER, MDNS_ENTRYTYPE_AUTHORITY,
                                                MDNS_ENTRYTYPE_ADDITIONAL };
    const uint16_t counts[3] = { an, ns, ar };
    /* Two walks: the first takes every record but A, so that by the second every SRV in
     * the packet is known and an A record is kept only if one of them points at it,
     * whatever the order the responder wrote them in. */
    size_t start = off;
    for (d->pass = 0; d->pass < 2; d->pass++) {
        off = start;
        for (int s = 0; s < 3; s++) {
            size_t got =
                mdns_records_parse(sock, NULL, 0, buf, len, &off, types[s], 0, counts[s], rec_cb, d);
            if (got != counts[s]) break;
        }
    }
}

/* RFC 6762 11: a response is accepted only when its source address is on the local link. It
 * must be on the link of the socket's interface and, since a socket bound to any address takes
 * what arrives on every interface, of the one it arrived on, when the system says which. An
 * address whose interface is not known then counts for none. */
static int from_link(const snc_disc *d, size_t i, const plat_from *f)
{
    return plat_onlink(d->addrs, d->naddrs, d->so[i].ifindex, d->so[i].ifname, f->ip) &&
           (!f->ifindex || plat_onlink(d->addrs, d->naddrs, f->ifindex, NULL, f->ip));
}

/* Read slot i's socket *s, of the pump's budget. */
static void pump_sock(snc_disc *d, size_t i, plat_sock *s)
{
    for (int k = 0; k < READ_BATCH && d->recs < REC_BUDGET && d->cmps < CMP_BUDGET; k++) {
        plat_from f;
        long n = plat_recv_from(*s, d->buf, PKT_MAX, &f);
        if (n < 0) {
            /* Closed behind our back: drop it. The number may be the application's by
             * now, so it is not used or closed again. */
            if (n == PLAT_ERR) *s = PLAT_BAD_SOCK;
            break;
        }
        if (f.port != d->src_port) continue; /* mDNS responses come from port 5353 */
        if (!from_link(d, i, &f)) continue;
        handle_packet(d, (int)i, d->buf, (size_t)n);
    }
}

void disc_pump(snc_disc *d, uint64_t now)
{
    int round = now >= d->next_round;
    if (round) {
        read_addrs(d);
        d->q_new = NEW_MAX;
        d->q_rot = ROTATE_MAX;
    }
    d->recs = 0;
    d->cmps = 0;
    size_t first = d->sock_next; /* the budget can run out: each socket gets to go first in turn */
    if (d->nso) d->sock_next = (first + 1) % d->nso;
    for (size_t j = 0; j < d->nso; j++) {
        size_t i = (first + j) % d->nso;
        /* Each socket is read until it fails, the other one's failure notwithstanding: a
         * closed one is then never closed again under a number reused meanwhile. */
        if (d->so[i].s != PLAT_BAD_SOCK) pump_sock(d, i, &d->so[i].s);
        if (d->so[i].m != PLAT_BAD_SOCK) pump_sock(d, i, &d->so[i].m);
    }
    if (round) d->next_round = now + ROUND_MS;
    if (round && d->send_queries) {
        round_queries(d);
        DISC_COUNT(d->st.rounds++);
    }
#ifdef SNC_TESTING
    if (d->recs > d->st.max_pump_records) d->st.max_pump_records = d->recs;
    if (d->cmps > d->st.max_pump_compares) d->st.max_pump_compares = d->cmps;
#endif
}
