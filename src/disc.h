/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * mDNS browse for ShieldLED service types. One socket per up IPv4 interface (and on POSIX one
 * more on port 5353, plat_mdns_member_open), opened
 * and closed as interfaces come, go and change address (looked at once a round);
 * a record is parsed, folded into a small entry table and reported through the emit
 * callback once an instance has its SRV, TXT and an A record. Nothing here blocks or
 * owns a thread: the loop calls disc_pump. Internal to the library.
 */
#ifndef SNC_DISC_H
#define SNC_DISC_H

#include "plat.h"
#include "shieldnet_client.h"

typedef struct snc_disc snc_disc;
typedef void (*disc_emit_fn)(void *ud, const snc_found *f);

/* What one browse spends at most. A disc_pump stops reading new datagrams after
 * DISC_REC_BUDGET record visits (each record is visited twice) or DISC_CMP_BUDGET full name
 * comparisons, and once it reaches DISC_CMP_HARD comparisons drops the rest of the
 * datagram it is reading. Each round sends at most
 * DISC_NEW_MAX follow-up datagrams for names just seen and DISC_ROTATE_MAX re-asking
 * unfinished ones. A full host table probes DISC_EVICT_PROBES hosts for one to drop. */
#define DISC_REC_BUDGET   4096
#define DISC_NEW_MAX      32
#define DISC_ROTATE_MAX   32
#define DISC_EVICT_PROBES 8
#define DISC_CMP_BUDGET   8192
#define DISC_CMP_HARD     (2 * DISC_CMP_BUDGET)

/* Service types one browse can take, and the room for one with its NUL ("_x._udp",
 * checked by the caller: snc_discover_services). */
#define DISC_SERVICES_MAX 8
#define DISC_SERVICE_LEN  32

/* Service types learnt from DNS-SD service type enumeration (RFC 6763 9) that one browse adds
 * to its own: at most DISC_ENUM_MAX, the first ones seen that are distinct from those it already
 * browses; the rest are dropped. Each costs a PTR question on every socket every round. */
#define DISC_ENUM_MAX 16

/* send_queries == 0 only reads (tests that feed the sockets by hand). Datagrams whose
 * source port is not src_port are dropped (5353 on a real network), and so are those whose
 * source address is not on their socket's link (plat_onlink), by the address list that every
 * round reads again. services are the
 * nservices (1..DISC_SERVICES_MAX) types to browse for, copied; NULL if one is
 * DISC_SERVICE_LEN long or more. */
snc_disc *disc_new(disc_emit_fn emit, void *ud, int send_queries, uint16_t src_port,
                   const char *const *services, size_t nservices);
/* Also enumerate the service types on the link (sled 8): every round asks for
 * _services._dns-sd._udp.local, and each answer naming a type "_sled_<family>._udp" (family 1 to
 * 10 letters and digits, in any case; anything else is dropped) is browsed for from then on, up
 * to DISC_ENUM_MAX of them. A type is matched from the record after its answer on; its
 * own PTR question goes out at once from the own port of the interface the answer came on, from
 * the round's budget for names just seen, from every interface's own port from the next round,
 * and from port 5353 in its rounds 1, 3, 7 and so on, counted from the round it was learnt in
 * or, if later, the round the interface's 5353 socket opened in. Call before the first
 * disc_pump. */
void disc_enumerate(snc_disc *d);
/* Closes the sockets it owns. */
void disc_free(snc_disc *d);
/* Add a non-blocking UDP socket seen as ifname. own != 0 hands it to the browse. */
int disc_add_sock(snc_disc *d, plat_sock s, const char *ifname, int own);
/* Open one mDNS socket per up IPv4 interface, each with its 5353 socket where that opens, and
 * from then on follow the interfaces in disc_pump. Returns how many interfaces were opened. */
int disc_open_ifaces(snc_disc *d);
size_t disc_nsocks(const snc_disc *d);
plat_sock disc_sock(const snc_disc *d, size_t i);
plat_sock disc_member_sock(const snc_disc *d, size_t i);
/* Read what is queued on every socket and send the periodic queries. Calls emit. */
void disc_pump(snc_disc *d, uint64_t now_ms);

#ifdef SNC_TESTING
/* Counters for tests: query datagrams built, queries with an empty name, the most record
 * visits and full name comparisons one disc_pump made (each record is visited twice),
 * host_wanted calls, all full name comparisons, query rounds started, follow-up datagrams
 * sent, and how many of those the rounds' re-asking sent. */
typedef struct {
    unsigned queries, empty_names, max_pump_records, max_pump_compares, wanted_calls,
        name_compares, rounds, followups, rotated;
} disc_stats;
void disc_get_stats(const snc_disc *d, disc_stats *out);
#endif

#endif
