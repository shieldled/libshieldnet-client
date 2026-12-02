/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * What the tests use from the OS beyond src/plat.h, on POSIX and on Windows (MinGW-w64,
 * where the threads and clocks come from winpthreads): BSD sockets, the routed interface
 * and the host's IPv4 addresses. Test code only.
 */
#ifndef TEST_NET_H
#define TEST_NET_H

#include "plat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <io.h>
#include <process.h>
#include <unistd.h> /* MinGW-w64's: usleep, getpid */
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#ifdef _WIN32
/* Every test program starts Winsock once, before any test opens a socket of its own. */
__attribute__((constructor)) static void test_net_wsa_start(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) abort();
}
#endif

static inline void test_sock_close(int s)
{
#ifdef _WIN32
    closesocket((SOCKET)s);
#else
    close(s);
#endif
}

/* Bound every blocking receive on s to ms milliseconds. */
static inline int test_sock_rcvtimeo(int s, int ms)
{
#ifdef _WIN32
    DWORD v = (DWORD)ms;
#else
    struct timeval v = { ms / 1000, (ms % 1000) * 1000 };
#endif
    return setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&v, sizeof v);
}

/* Room in s's buffers for a few datagrams of the largest size. */
static inline void test_sock_big_buffers(plat_sock s)
{
    int v = 1 << 18;
    (void)setsockopt((int)s, SOL_SOCKET, SO_RCVBUF, (const char *)&v, sizeof v);
    (void)setsockopt((int)s, SOL_SOCKET, SO_SNDBUF, (const char *)&v, sizeof v);
}

static inline int test_setenv(const char *name, const char *value)
{
#ifdef _WIN32
    return _putenv_s(name, value) == 0 ? 0 : -1;
#else
    return setenv(name, value, 1);
#endif
}

/* A directory for temporary files. */
static inline const char *test_tmpdir(void)
{
#ifdef _WIN32
    const char *t = getenv("TEMP");
    return t && *t ? t : ".";
#else
    const char *t = getenv("TMPDIR");
    return t && *t ? t : "/tmp";
#endif
}

/* The local address a connect() to a TEST-NET-1 address picks; no datagram is sent. */
static inline int test_routed_addr(uint8_t ip[4])
{
    static const uint8_t dst[4] = { 192, 0, 2, 1 };
    uint16_t port;
    plat_sock s = plat_udp_open();
    if (s == PLAT_BAD_SOCK) return -1;
    int r = plat_udp_connect4(s, dst, 9) == 0 ? plat_udp_local4(s, ip, &port) : -1;
    plat_sock_close(s);
    return r;
}

/* Every IPv4 address of this host as {interface name, index, PLAT_IF_* flags, address},
 * from getifaddrs or GetAdaptersAddresses: what plat_ifaddrs sees, read independently.
 * Returns a malloc'd array (free with free()) and its length in *n, or NULL. */
static inline plat_ifaddr *test_host_addrs(size_t *n)
{
    *n = 0;
#ifdef _WIN32
    ULONG len = 65536;
    IP_ADAPTER_ADDRESSES *list = malloc(len);
    if (!list) return NULL;
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, NULL, list,
                             &len) != NO_ERROR) {
        free(list);
        return NULL;
    }
    size_t cap = 0;
    for (IP_ADAPTER_ADDRESSES *p = list; p; p = p->Next)
        for (IP_ADAPTER_UNICAST_ADDRESS *u = p->FirstUnicastAddress; u; u = u->Next) cap++;
    plat_ifaddr *out = calloc(cap ? cap : 1, sizeof *out);
    if (!out) {
        free(list);
        return NULL;
    }
    for (IP_ADAPTER_ADDRESSES *p = list; p; p = p->Next) {
        char name[64];
        if (!p->FriendlyName ||
            WideCharToMultiByte(CP_UTF8, 0, p->FriendlyName, -1, name, sizeof name, NULL, NULL) <= 1)
            snprintf(name, sizeof name, "%s", p->AdapterName ? p->AdapterName : "");
        unsigned fl = (p->OperStatus == IfOperStatusUp ? PLAT_IF_UP : 0) |
                      ((p->Flags & IP_ADAPTER_NO_MULTICAST) ? 0 : PLAT_IF_MULTICAST) |
                      (p->IfType == IF_TYPE_SOFTWARE_LOOPBACK ? PLAT_IF_LOOPBACK : 0) |
                      (p->IfType == IF_TYPE_PPP || p->IfType == IF_TYPE_TUNNEL ? PLAT_IF_P2P : 0);
        for (IP_ADAPTER_UNICAST_ADDRESS *u = p->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            plat_ifaddr *e = &out[(*n)++];
            snprintf(e->name, sizeof e->name, "%s", name);
            e->index = p->IfIndex;
            e->flags = fl;
            memcpy(e->ip, &((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr, 4);
        }
    }
    free(list);
    return out;
#else
    struct ifaddrs *ifa, *p;
    if (getifaddrs(&ifa) != 0) return NULL;
    size_t cap = 0;
    for (p = ifa; p; p = p->ifa_next) cap++;
    plat_ifaddr *out = calloc(cap ? cap : 1, sizeof *out);
    if (!out) {
        freeifaddrs(ifa);
        return NULL;
    }
    for (p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        plat_ifaddr *e = &out[(*n)++];
        snprintf(e->name, sizeof e->name, "%s", p->ifa_name);
        e->index = if_nametoindex(p->ifa_name);
        e->flags = ((p->ifa_flags & IFF_UP) ? PLAT_IF_UP : 0) |
                   ((p->ifa_flags & IFF_MULTICAST) ? PLAT_IF_MULTICAST : 0) |
                   ((p->ifa_flags & IFF_LOOPBACK) ? PLAT_IF_LOOPBACK : 0) |
                   ((p->ifa_flags & IFF_POINTOPOINT) ? PLAT_IF_P2P : 0);
        memcpy(e->ip, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, 4);
    }
    freeifaddrs(ifa);
    return out;
#endif
}

/* The interfaces a browse opens sockets on, in order: malloc'd, *n long, or NULL. */
static inline plat_iface *test_mdns_ifaces(size_t *n)
{
    size_t na;
    *n = 0;
    plat_ifaddr *a = plat_ifaddrs(&na);
    plat_iface *out = a ? calloc(na + 1, sizeof *out) : NULL;
    if (out) *n = plat_mdns_select(a, na, out);
    free(a);
    return out;
}

/* test_routed_addr's address, and the interface that holds it. */
static inline int test_routed_iface(uint8_t ip[4], plat_ifaddr *iface)
{
    if (test_routed_addr(ip) != 0) return -1;
    size_t n;
    plat_ifaddr *a = test_host_addrs(&n);
    int r = -1;
    for (size_t i = 0; a && i < n && r != 0; i++)
        if (memcmp(a[i].ip, ip, 4) == 0) {
            *iface = a[i];
            r = 0;
        }
    free(a);
    return r;
}

/* The index of the interface with this name (as plat_ifaddrs names it), or 0. */
static inline unsigned test_if_index(const char *name)
{
#ifdef _WIN32
    size_t n;
    plat_ifaddr *a = test_host_addrs(&n);
    unsigned idx = 0;
    for (size_t i = 0; a && i < n && !idx; i++)
        if (strcmp(a[i].name, name) == 0) idx = a[i].index;
    free(a);
    return idx;
#else
    return if_nametoindex(name);
#endif
}

#endif
