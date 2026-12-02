/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* Shared helpers for the examples: argument parsing, the PSK file and sleeping. Not
 * part of the library. POSIX and Windows (MinGW-w64). */
#ifndef SNC_EXAMPLES_COMMON_H
#define SNC_EXAMPLES_COMMON_H

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <io.h>
#else
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#define EX_OPEN_FLAGS (O_RDONLY | O_BINARY | O_NOINHERIT)
#else
#define EX_OPEN_FLAGS (O_RDONLY | O_CLOEXEC)
#endif

/* Sleep for ns nanoseconds (Windows: rounded up to whole milliseconds). */
static inline void ex_sleep_ns(long ns)
{
#ifdef _WIN32
    Sleep((DWORD)((ns + 999999) / 1000000));
#else
    struct timespec ts = { ns / 1000000000L, ns % 1000000000L };
    nanosleep(&ts, NULL);
#endif
}

/* Wipe that the compiler may not drop. */
static inline void ex_wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static inline int ex_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Exactly 2*want hex digits, nothing else. */
static inline int ex_unhex(const char *hex, uint8_t *out, size_t want)
{
    if (strlen(hex) != want * 2) return -1;
    for (size_t i = 0; i < want; i++) {
        int hi = ex_hex_nibble(hex[2 * i]), lo = ex_hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* Dotted-decimal IPv4 syntax only; the library decides whether the address is usable. */
static inline int ex_valid_ipv4(const char *s)
{
    struct in_addr a;
    return s != NULL && inet_pton(AF_INET, s, &a) == 1 ? 0 : -1;
}

/* Strict decimal: the whole string, within [lo, hi]. */
static inline int ex_parse_ulong(const char *s, unsigned long lo, unsigned long hi, unsigned long *out)
{
    char *end;
    if (s == NULL || *s < '0' || *s > '9') return -1;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || *end != '\0' || v < lo || v > hi) return -1;
    *out = v;
    return 0;
}

/* The 32-byte PSK from the file named by SHIELDNET_PSK_FILE: 64 hex characters,
 * trailing whitespace allowed. Same rules as host/sn_client_host.c: a file
 * readable by group or other only warns (POSIX; Windows has no mode bits to check,
 * so there is no warning); read(2) not stdio, so no FILE buffer keeps a copy; the
 * local buffer is wiped on every path. The key is never printed. Returns 0, or -1
 * after a message on stderr. */
static inline int ex_load_psk(uint8_t psk[32])
{
    char buf[130];
    size_t n = 0;
    int rc = -1;
    const char *path = getenv("SHIELDNET_PSK_FILE");
    if (path == NULL || *path == '\0') {
        fprintf(stderr, "no PSK: set SHIELDNET_PSK_FILE to a file holding 64 hex characters\n");
        return -1;
    }
    int fd = open(path, EX_OPEN_FLAGS);
    if (fd < 0) { perror(path); return -1; }
#ifndef _WIN32
    struct stat sb;
    if (fstat(fd, &sb) == 0 && (sb.st_mode & 077))
        fprintf(stderr, "warning: %s is accessible to group/other\n", path);
#endif
    for (;;) {
        ssize_t r = read(fd, buf + n, sizeof buf - 1 - n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { if (r < 0) n = sizeof buf; break; } /* read error: reject */
        n += (size_t)r;
        if (n == sizeof buf - 1) break; /* too long for 64 hex + whitespace */
    }
    close(fd);
    while (n > 0 && n < sizeof buf - 1 &&
           (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t'))
        n--;
    if (n == 64 && memchr(buf, '\0', n) == NULL) {
        buf[n] = '\0';
        rc = ex_unhex(buf, psk, 32);
    }
    ex_wipe(buf, sizeof buf);
    if (rc != 0) {
        ex_wipe(psk, 32);
        fprintf(stderr, "bad PSK file: want exactly 64 hex characters\n");
    }
    return rc;
}

/* Copy s into out (cap >= 1 bytes) for printing. Bytes 0x20-0x7e pass, a backslash becomes
 * two, and every other byte becomes \xHH. snc_found strings and a device's caps are network
 * data: this keeps control characters and tabs out of the terminal and out of the
 * tab-separated output. What does not fit is cut before a whole escape. Returns out. */
static inline const char *ex_escape(char *out, size_t cap, const char *s)
{
    static const char hex[] = "0123456789abcdef";
    size_t n = 0;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        char e[4];
        size_t el;
        if (c == '\\') {
            e[0] = e[1] = '\\';
            el = 2;
        } else if (c >= 0x20 && c <= 0x7e) {
            e[0] = (char)c;
            el = 1;
        } else {
            e[0] = '\\';
            e[1] = 'x';
            e[2] = hex[c >> 4];
            e[3] = hex[c & 15];
            el = 4;
        }
        if (n + el >= cap) break;
        for (size_t k = 0; k < el; k++) out[n++] = e[k];
    }
    out[n] = 0;
    return out;
}

#endif
