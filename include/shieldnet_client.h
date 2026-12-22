/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * libshieldnet-client: discover, control and stream to ShieldLED devices over
 * shieldnet v1. Public C API, prefix snc_. Linux and 64-bit Windows (MinGW-w64),
 * IPv4 only.
 *
 * ---------------------------------------------------------------------------
 * Model
 * ---------------------------------------------------------------------------
 * One snc_ctx owns one I/O thread and any number of devices. Blocking calls
 * post work to the I/O thread and wait; every blocking call takes a timeout_ms
 * and returns SNC_ETIMEOUT when it expires, with these exceptions: snc_discover
 * runs for the whole timeout and returns SNC_OK; snc_get_device_info ignores
 * timeout_ms (it is cached); snc_set_ntp_server has no timeout argument (an
 * internal 2000 ms); snc_close waits for in-flight calls with no bound.
 * snc_push_frame, snc_frame_max_len and snc_frame_busy never block.
 * For the other calls that return SNC_ETIMEOUT, a timeout_ms of 0 expires before
 * anything is sent: the call returns SNC_ETIMEOUT unless an error from the device's
 * state (such as SNC_ESESSION_DEAD) comes first. That includes snc_reconnect. A
 * reconnect that times out before it started, or gets no socket, keeps the error
 * calls returned before it.
 * snc_connect is different: its timeout_ms of 0 means the default.
 *
 * Thread safety: every snc_* function may be called from any thread, EXCEPT
 * that a handle (snc_device) must not be used after snc_close returns for it,
 * and snc_ctx_free must not run while another thread is inside a call on that
 * context or on one of its devices. Using a handle after snc_close or
 * snc_ctx_free is undefined behaviour.
 *
 * The I/O thread has the signal mask of the thread that calls snc_ctx_new (POSIX).
 * A signal that the application blocks only after that, to read it with signalfd or
 * sigwait, can be taken by the I/O thread instead: block it before snc_ctx_new.
 *
 * Callbacks (snc_found_fn, snc_event_fn, snc_reply_fn) run on the I/O thread.
 * They must be short and must not block. Any blocking snc_* call made from a
 * callback returns SNC_EDEADLK, whichever context its handle belongs to.
 * snc_close called from a callback only marks the device closing; it is freed
 * after the callback returns. snc_ctx_free called from a callback likewise
 * tears the context down after the callback returns. Like any snc_ctx_free, it
 * must not run while another thread is inside a call on the context, snc_discover
 * included: so no callback may call it while a snc_discover runs, and a found
 * callback never may.
 *
 * Blocking calls on one device are served FIFO, one request in flight at a
 * time. timeout_ms covers the time spent queued behind earlier calls.
 *
 * ---------------------------------------------------------------------------
 * Connecting
 * ---------------------------------------------------------------------------
 * snc_connect performs shieldnet's take-control handshake against a device you
 * name by address, raw 8-byte device_id and 32-byte pre-shared key. Discovery
 * reports the mDNS instance name verbatim in snc_found.instance; when it is a
 * canonical UUID, snc_device_id_from_instance gives the device_id (sled 8). Any
 * other naming is the application's to map.
 *
 * The device is checked against shieldnet's source rule (transport 7.2) before
 * anything is sent: loopback, multicast and the broadcast address of any
 * local subnet are refused with SNC_EARG. SNC_CONNECT_SAME_HOST is a
 * development-only flag that drops the own-address part of that check (for a
 * device on this same machine). Loopback, multicast and every local subnet's
 * broadcast stay refused regardless of it; with it, so does every local subnet's
 * network address.
 *
 * There is no automatic re-admission. When a session ends (liveness expiry,
 * desync, a broken or exhausted stream) pending and later calls fail and
 * SNC_EV_SESSION_DEAD fires; call snc_reconnect to take control again. A
 * controller that another one displaced learns nothing until it next sends,
 * and then sees liveness expiry. snc_close fires SNC_EV_CLOSED, not
 * SNC_EV_SESSION_DEAD. snc_reconnect on a device whose session has not ended
 * returns SNC_EARG (a late SNC_EV_SESSION_DEAD handler may see this and can
 * ignore it). snc_reconnect sends from a new socket, so it works after the host's
 * address has changed (an idle session notices that only when a call fails), and
 * checks the source rule again, so a device whose address it refuses by then gives
 * SNC_EARG too and stays ended. While there is no route to the device it returns
 * SNC_EIO at once, as snc_connect does, and can be called again later: pause between
 * such calls.
 *
 * A call whose capability check (the pts check of snc_set_ntp_server) ran
 * against a session that snc_reconnect has since replaced returns
 * SNC_ESESSION_DEAD and sends nothing, although a session is up again: call
 * it again rather than snc_reconnect (which then returns SNC_EARG).
 *
 * A call must not START on a handle concurrently with snc_close on it; calls
 * already blocked return SNC_ENOT_CONNECTED. The rule covers snc_push_frame,
 * snc_frame_max_len and snc_frame_busy: stop the thread that pushes frames to a
 * device before closing it. After snc_set_event_cb(dev, NULL, ...) one
 * already-dispatched callback may still run, so keep `ud` alive until SNC_EV_CLOSED.
 *
 * ---------------------------------------------------------------------------
 * Pixel frames
 * ---------------------------------------------------------------------------
 * snc_push_frame hands one frame to a one-slot per-device mailbox and returns.
 * If the slot is still occupied (the previous frame has not been sent, e.g.
 * because the device's receive window is full), it returns SNC_EBUSY and the
 * frame is NOT queued: drop it or retry on the next tick. A display drops the
 * frame for every device (sled 6.4.5) by checking snc_frame_busy on every
 * device before pushing. That is the backpressure signal. A queued frame is never silently replaced.
 *
 * The pixel stride on the wire is ALWAYS 4 bytes per pixel, whatever the
 * strip's bpp: len must be a multiple of 4 and at most strips*leds*4.
 * Partial frames are legal, but on current firmware the part of the strip a
 * partial frame does not touch shows a frame from 2-3 publishes earlier
 * (triple buffering), so mixing partial and full frames flickers.
 *
 * A device that advertises "pixel" DROPS pixel frames unless it is in PIXEL mode
 * (mode 1, sled 4.3). A device whose only mode is PIXEL is always in it; one that has
 * other modes (snc_get_mode) needs snc_set_mode(dev, 1, ...) before the first frame
 * and again after every snc_reconnect (a rebooted device comes back in its
 * initial mode). A device without "pixel" has no PIXEL mode and refuses frames (snc_push_frame and
 * snc_frame_max_len return SNC_ENOTSUP). The device also drops frames while
 * Art-Net has taken over; snc_get_status reports output_enabled, which is the
 * caller's check. snc_push_frame does not switch modes.
 *
 * A frame (28-byte header plus pixels) must fit the device's envelope and the
 * session; snc_frame_max_len reports the largest pixel length, and larger frames
 * return SNC_ETOO_LARGE. Frame and bulk bodies are compressed when that
 * shrinks them, never padded; control messages are padded, never compressed (unpadded when the
 * padding class would exceed the device's envelope).
 *
 * Frame times: snc_frame_times computes the not_before / not_after pair once
 * per frame so every device in a show gets the same values. Times are
 * nanoseconds since the Unix epoch on the host's real-time clock.
 */
#ifndef SNC_SHIELDNET_CLIENT_H
#define SNC_SHIELDNET_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- export macros -------------------------------------------------------
 * Static consumers define SNC_STATIC. On Windows the DLL exports the SNC_API
 * functions (dllexport while it is built, dllimport for its users). */
#if defined(SNC_STATIC)
#  define SNC_API
#elif defined(_WIN32)
#  if defined(SNC_BUILDING)
#    define SNC_API __declspec(dllexport)
#  else
#    define SNC_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define SNC_API __attribute__((visibility("default")))
#else
#  define SNC_API
#endif

#define SNC_VERSION_MAJOR 1
#define SNC_VERSION_MINOR 0
#define SNC_VERSION_PATCH 2

/* ---- errors (negative, fixed; never renumbered) ------------------------- */
#define SNC_OK              0
#define SNC_EARG           -1  /* bad argument, or an address rejected by the source rule (transport 7.2) */
#define SNC_ENOMEM         -2
#define SNC_EIO            -3  /* local I/O or internal send failure */
#define SNC_ETIMEOUT       -4
#define SNC_EADMISSION     -5  /* the handshake did not complete */
#define SNC_ESESSION_DEAD  -6  /* the session ended (liveness, broken, superseded, ...) */
#define SNC_ENOT_CONNECTED -7  /* no established session (closed, mid-reconnect, or after a snc_reconnect that was started and failed) */
#define SNC_EBUSY          -8  /* mailbox or queue occupied; nothing was queued */
#define SNC_ETOO_LARGE     -9  /* body over what the device's envelope or the session allows, or a buffer too small for the answer */
#define SNC_EDESYNC       -10  /* the session's byte stream lost framing */
#define SNC_EDEVICE       -11  /* the device answered with a non-OK ACK status (also snc_connect/snc_reconnect, for the admitting GET_DEVICE_INFO) */
#define SNC_EPROTO        -12  /* the device's reply was malformed or missing */
#define SNC_EDEADLK       -13  /* a blocking call was made from a callback */
#define SNC_ENOTSUP       -14  /* not supported (IPv6 address; NTP without pts; frames without pixel) */
#define SNC_ENOTIMPL      -15  /* declared but not implemented yet */

/* ---- flags and events ---------------------------------------------------- */
#define SNC_PAD       1  /* snc_request: pad to a size class (control messages) */
#define SNC_COMPRESS  2  /* snc_request: compress if it shrinks (bulk content) */
#define SNC_NO_REPLY  4  /* snc_request: send, wait for no ACK, return SNC_OK once accepted */

#define SNC_CONNECT_SAME_HOST 1  /* snc_connect_opts.flags: development only, see above */

#define SNC_EV_SESSION_DEAD 1
#define SNC_EV_CLOSED       2

/* ---- opaque handles ------------------------------------------------------ */
typedef struct snc_ctx snc_ctx;
typedef struct snc_device snc_device;

/* ---- structs -------------------------------------------------------------
 * Every struct that crosses the API in caller memory starts with size_t
 * struct_size, and the caller sets it to sizeof(the struct). That covers the
 * input structs (snc_connect_opts) and the output structs the
 * library fills (snc_device_info, snc_status,
 * snc_ack). snc_ctx_opts is reserved: snc_ctx_new currently ignores opts
 * entirely, and NULL is fine.
 *   - For an output struct the library writes only min(struct_size, sizeof)
 *     bytes and never writes struct_size itself.
 *   - A struct_size below this version's sizeof of that struct returns
 *     SNC_EARG and writes nothing (except an snc_ack passed with
 *     SNC_NO_REPLY, which snc_request ignores).
 *   - snc_ack pointers may still be NULL.
 *   - snc_found is exempt: the library owns it and passes it const to the
 *     callback. */

typedef struct snc_ctx_opts {
    size_t struct_size;
    /* reserved */
} snc_ctx_opts;

typedef struct snc_connect_opts {
    size_t      struct_size;
    const char *addr;        /* IPv4, dotted decimal */
    uint16_t    port;
    uint8_t     device_id[8];/* raw 8-byte transport device_id */
    uint8_t     psk[32];     /* copied into the session; the library wipes its own copies */
    uint32_t    timeout_ms;  /* handshake deadline; 0 means the default, longer than any attempt can last (7600 ms with the spec's timer values) */
    uint32_t    flags;       /* SNC_CONNECT_* */
} snc_connect_opts;

/* instance, host, label and caps are copied from the network unchecked: any byte but
 * NUL, control characters included. Escape them before printing them or putting them in
 * a log, a command line or markup (the examples use ex_escape). service is one of the
 * browsed types, in the letter case the responder used; addr is formatted here;
 * ifname is the local interface name. */
typedef struct snc_found {
    char     instance[64];   /* mDNS instance name, verbatim */
    char     host[256];
    char     addr[16];       /* IPv4, dotted decimal */
    uint16_t port;
    char     service[32];
    char     label[64];
    char     caps[256];      /* a hint only; snc_get_device_info is authoritative */
    char     ifname[64];     /* interface it was seen on */
} snc_found;

typedef struct snc_device_info {
    size_t   struct_size;
    uint32_t envelope;       /* largest message the device accepts, as its Size: the sealed body with its 16-byte tag. The largest body (before compression) is 16 bytes less. */
    uint16_t strips;
    uint16_t leds;
    uint8_t  bpp;            /* the strip's colour depth, 3 or 4; NOT the frame stride */
    char     caps[256];      /* comma-joined capability names: empty-valued fields plus pixel/pts whatever their value; a valued x- or future capability is not listed (use snc_has_capability or snc_get_device_info_raw). May be cut short: see caps_truncated. The names are the device's bytes, unchecked: escape them before printing. */
    uint8_t  reserved0[4];   /* unused, zero */
    uint8_t  has_pixel;      /* the device advertises "pixel" (accepts pixel frames) */
    uint8_t  has_pts;        /* the device advertises "pts" (scheduled presentation) */
    uint8_t  caps_truncated; /* caps was cut short; the flags above are still exact */
} snc_device_info;

typedef struct snc_status {
    size_t   struct_size;
    uint64_t frame_count;
    uint64_t command_count;
    uint64_t pixel_frames_dropped;
    uint32_t led_refresh_errors;
    uint8_t  mode;
    uint8_t  connected;      /* 0 or 1 */
    uint8_t  output_enabled; /* 0 or 1 */
    uint8_t  reserved0;
    uint8_t  ext[44];        /* STATUS bytes 32-75, the extension block, verbatim (sled 5.2); meaningful only under the capability of the extension that fills it */
    uint8_t  brightness;
    uint8_t  target_fps;
} snc_status;

#define SNC_ACK_DETAIL_MAX 256

typedef struct snc_ack {
    size_t   struct_size;
    uint8_t  orig_kind;
    uint8_t  status;         /* 0 OK, 1 INVALID_ARG, 5 OOM, 6 UNKNOWN_KIND, 7 MODE_MISMATCH;
                                other values are the device's own (sled 5.1) */
    uint64_t orig_message_num;
    uint16_t detail_len;
    uint8_t  detail[SNC_ACK_DETAIL_MAX];
} snc_ack;

#define SNC_MAX_TYPED_REPLY 10714u  /* the largest typed reply this library accepts */
#define SNC_DISCOVER_SERVICES_MAX 8 /* service types one snc_discover_services call browses */

/* ---- callbacks (all run on the I/O thread) ------------------------------- */
typedef void (*snc_found_fn)(void *ud, const snc_found *f);
/* Why a session ended, the `reason` argument of snc_event_fn. Fixed, never
 * renumbered. SNC_END_NONE is always the value for SNC_EV_CLOSED. There is no
 * "superseded" reason: a controller that another one displaced learns nothing
 * until it next sends and then sees its session die by liveness, so it gets
 * SNC_END_LIVENESS. An end during snc_connect or snc_reconnect is NOT reported
 * here; that call returns SNC_EADMISSION. */
#define SNC_END_NONE          0
#define SNC_END_LIVENESS      1
#define SNC_END_DESYNC        2
#define SNC_END_BROKEN        3
#define SNC_END_SEQ_EXHAUSTED 4
#define SNC_END_INTERNAL      5

typedef void (*snc_event_fn)(void *ud, snc_device *d, int event, int reason);
/* Runs on the I/O thread inside a blocked snc_request call, so it must not call
 * snc_ctx_free (see snc_ctx_free above for callbacks in general). */
typedef void (*snc_reply_fn)(void *ud, uint8_t kind, const uint8_t *body, size_t len);

/* ---- library ------------------------------------------------------------- */
SNC_API const char *snc_version(void);          /* "MAJOR.MINOR.PATCH", static storage */
SNC_API const char *snc_strerror(int err);      /* static storage; never NULL */

/* ---- context ------------------------------------------------------------- */
/* opts may be NULL. Starts the I/O thread. Returns NULL on failure. */
SNC_API snc_ctx *snc_ctx_new(const snc_ctx_opts *opts);
/* Closes every device and stops the I/O thread. NULL is a no-op. Called again from a
 * callback while that teardown runs (e.g. from the SNC_EV_CLOSED it fires), it is a
 * no-op. Any call after the context is gone, including a second call from another
 * thread once a callback has started the teardown, is undefined behaviour. */
SNC_API void snc_ctx_free(snc_ctx *ctx);

/* ---- discovery ----------------------------------------------------------- */
/* Browse mDNS for timeout_ms (blocking) for ShieldLED devices of every family (sled 8):
 * each round also asks for the link's service types (DNS-SD service type enumeration,
 * RFC 6763 section 9) and browses each "_sled_<family>._udp" named in the answers (family 1 to
 * 10 letters and digits, in any case; such as _sled_s3._udp) from the answer on, up to 16 of
 * them per call: the first distinct ones seen, so a host announcing 16 forged types keeps
 * further ones from being browsed. Any other type an answer names is ignored. It browses
 * _sled_s1._udp, _sled_l1._udp and _sled_x1._udp whether or not they are enumerated, for
 * devices that do not answer the enumeration: the two the specification names, and the
 * one ShieldLED's x1 boards announce. snc_discover_services browses the application's own
 * list instead, without enumerating. On every up IPv4 interface except
 * loopback, point-to-point and non-multicast ones (with no other, SNC_EIO), calling cb
 * on the I/O thread for each device seen. IPv4 (A records) only, one address per interface: the first seen. The
 * instance name is reported verbatim. A device seen on two interfaces is reported once
 * per interface (snc_found.ifname). A device is reported once, when its SRV, TXT and A
 * records are all known; one that never gets a TXT or an A record is not reported. Records
 * with TTL 0, goodbyes (RFC 6762 section 10.1), are ignored.
 * The interfaces are looked at again every second: one that comes up, gets its first address
 * or has its address replaced during the call is browsed from then on, and what was reported
 * on it is not reported again (an interface that goes away and comes back is the same one if
 * its name is; one renamed while up, to the name of one that went away in the same call, can
 * have its devices reported again). The call goes on when the last interface is gone. It browses up to 16
 * interfaces, those that have gone away included; others are not browsed.
 * Responses must come from UDP port 5353 and from a source address on the local link (RFC
 * 6762 section 11): within a prefix of the interface browsed on and, on Linux, also of the
 * interface the response arrived on, or an address of this host. The address is not
 * authenticated: the check drops answers that name another subnet, not forged ones that name
 * this one. An mDNS relay between subnets must answer from its own address on this link; one
 * that passes on the device's address finds no device here. On a Linux host with two
 * interfaces on one wire, in different subnets or one with no IPv4 address, an answer can
 * arrive on the other interface and be dropped; with the sysctl net.ipv4.conf.all.arp_ignore
 * set to 1, each interface answers ARP for its own addresses only.
 * Every round's questions go out on an interface from a port of the browse's own, which a
 * device answers by unicast to that port. On Linux (and, untested, other POSIX systems) each
 * PTR question also goes out from UDP port 5353, which a device answers by multicast to
 * 224.0.0.251:5353, in its rounds 1, 3, 7, 15 and so on (intervals that double, RFC 6762
 * section 5.2), counted from the later of when the interface's 5353 socket opened and, for a
 * type learnt from the enumeration, when it was learnt; follow-ups do not. Each browse starts
 * this schedule over, without known answers. That
 * socket shares the port with other mDNS software on the host that sets SO_REUSEADDR (one
 * that binds port 5353 without it cannot start while a browse runs) and, bound to
 * 224.0.0.251, takes none of its unicast; where it cannot open, the interface is browsed from
 * its own port alone and the socket is tried again every round. Windows has no 5353 socket.
 * A host firewall that drops unsolicited inbound UDP must admit one of the two answers: UDP
 * to 224.0.0.251:5353 (ufw's default rules do) or, and on Windows only this, UDP from source
 * port 5353 on the local network.
 * A pass of the I/O loop stops reading new datagrams after about 2048 records or 8192
 * name comparisons (they are read on the next pass, as far as the socket buffer holds
 * them; once a pass reaches 16384 comparisons, the rest of the datagram being read is
 * dropped), and each one-second round sends at most 64 follow-up query datagrams: 32 for
 * names just seen, 32 re-asking unfinished ones. A host flooding forged answers therefore delays
 * discovery instead of stalling connected devices. A device that answers with its
 * SRV, TXT and A records together (RFC 6763 12.1; ESP-IDF's mdns does) needs no
 * follow-up; during such a flood one that does may take a minute or more to appear.
 * Browse for at least a few seconds (snc-discover uses 3).
 * Limit: up to 512 device-and-interface pairs are tracked per call. When that table is
 * full, a device still waiting for its records is dropped to make room for a new one; a
 * device already reported is never dropped, so with more than 512 reported the rest are
 * not seen.
 * Returns SNC_OK when the browse ran for the whole timeout_ms (an expired timeout is the
 * normal end, not SNC_ETIMEOUT); SNC_EARG for a NULL ctx or cb; SNC_EDEADLK from a
 * callback; SNC_EBUSY while another snc_discover runs on this context; SNC_ENOMEM;
 * SNC_EIO when no interface could be opened or the context is dead
 * (SNC_ENOT_CONNECTED if snc_ctx_free has begun, which the thread-safety rule above
 * forbids while snc_discover runs). cb must not call snc_ctx_free. The call returns
 * later than timeout_ms by as long as callbacks on this context keep the I/O thread
 * busy. */
SNC_API int snc_discover(snc_ctx *ctx, uint32_t timeout_ms, snc_found_fn cb, void *ud);
/* snc_discover for the count (1..SNC_DISCOVER_SERVICES_MAX) service types the
 * application names, such as a custom device's own: each "_<name>._udp" without
 * ".local", the name 1 to 15 letters, digits, '-' or '_'. Matched without regard to
 * letter case; snc_found.service is the one a device answered for. Everything else is
 * as snc_discover, which is this call with the three types above plus the enumerated
 * ones; this call does not enumerate. SNC_EARG for a NULL
 * or empty list, more than SNC_DISCOVER_SERVICES_MAX types, or one that is not of that
 * form; nothing is sent then. */
SNC_API int snc_discover_services(snc_ctx *ctx, const char *const *services, size_t count,
                                  uint32_t timeout_ms, snc_found_fn cb, void *ud);

/* ---- connection ---------------------------------------------------------- */
SNC_API int  snc_connect(snc_ctx *ctx, const snc_connect_opts *opts, snc_device **out);
/* Copies the 8-byte device_id passed to snc_connect. */
SNC_API int  snc_device_id(const snc_device *dev, uint8_t out[8]);
/* sled 8: when an mDNS instance name is a canonical 36-character UUID, the device_id is its
 * last six bytes followed by two zero bytes. SNC_EARG, out untouched, for any other name. */
SNC_API int  snc_device_id_from_instance(const char *instance, uint8_t out[8]);
/* Take control again after the session ended, from a new socket. Pixel mode is NOT
 * restored. A timeout_ms of 0 times out at once unless one of the errors below comes
 * first; the error calls returned before it then still applies. SNC_EARG: the session has
 * not ended, or the source rule now refuses the device's address (transport 7.2).
 * SNC_EIO: the context has ended, or the host's addresses could not be listed or no
 * socket could be opened and connected (no route to the device, no descriptor left). In
 * the second case snc_reconnect can be called again, after a pause, and other calls
 * (snc_ping) keep returning the error they did; on an ended context they return SNC_EIO.
 * After a reconnect that was started and failed, calls that need a session return
 * SNC_ENOT_CONNECTED until one succeeds. */
SNC_API int  snc_reconnect(snc_device *dev, uint32_t timeout_ms);
/* Ends the session and frees the handle. The handle is invalid on return. */
SNC_API void snc_close(snc_device *dev);
/* cb may be NULL to clear. Receives SNC_EV_SESSION_DEAD (with an SNC_END_* reason)
 * and SNC_EV_CLOSED (reason SNC_END_NONE). A SNC_EV_SESSION_DEAD that happens while no
 * callback is set is kept and delivered to the next callback set, so clearing cb does
 * not discard it. A SNC_EV_SESSION_DEAD not yet delivered when a snc_reconnect is
 * accepted (passes its checks) is dropped, with or without a callback, even if it then
 * times out before starting (timeout_ms 0) or gets no socket (SNC_EIO): the caller
 * already knows the session ended.
 * A snc_reconnect refused before that (SNC_EARG, SNC_EDEADLK, SNC_ENOT_CONNECTED,
 * SNC_ENOMEM, and SNC_EIO for an ended context or addresses that could not be listed)
 * keeps it. */
SNC_API int  snc_set_event_cb(snc_device *dev, snc_event_fn cb, void *ud);

/* ---- queries (blocking) -------------------------------------------------- */
/* Sends PING and waits for the device's ACK (sled 4.1; it has no other effect).
 * SNC_OK once it arrives, SNC_EDEVICE for a non-OK ACK status, SNC_ETIMEOUT if
 * none comes within timeout_ms. */
SNC_API int snc_ping(snc_device *dev, uint32_t timeout_ms);
/* Cached from the connect handshake; does not touch the network.
 * Output structs: set out->struct_size = sizeof(*out) before the call. */
SNC_API int snc_get_device_info(snc_device *dev, snc_device_info *out, uint32_t timeout_ms);
/* The DEVICE_INFO body of the current session, as received: [u8 namelen][name][u8 vallen][value] pairs, at most 1024 bytes. *len is always set on SNC_OK and SNC_ETOO_LARGE (buf too small; nothing copied). Does not touch the network. */
SNC_API int snc_get_device_info_raw(snc_device *dev, uint8_t *buf, size_t cap, size_t *len);
/* Sends GET_STATUS and fills out from the device's STATUS (sled 5.2): frame,
 * command and dropped-frame counts, mode, output state, brightness, target fps.
 * Asks the device each time. Set out->struct_size = sizeof(*out) first; out is
 * written only on SNC_OK. */
SNC_API int snc_get_status(snc_device *dev, snc_status *out, uint32_t timeout_ms);
/* mode: the device's current mode (sled 4.3); 1 is PIXEL. output_enabled: 0 or 1; 0 while Art-Net has taken over. */
SNC_API int snc_get_mode(snc_device *dev, uint8_t *mode, uint8_t *output_enabled,
                         uint32_t timeout_ms);
/* 1 if `name` is a field of this session's DEVICE_INFO, whatever its value (sled 5.3), 0 if
 * not. Whole-name match, read from the complete DEVICE_INFO, not the truncated caps string.
 * Compare with 1: a negative error is not "present". SNC_EARG for a NULL argument; the
 * session error (as snc_get_status gives) when the session is not usable. Callable from a callback. */
SNC_API int snc_has_capability(snc_device *dev, const char *name);

/* ---- commands (blocking; each waits for the device's ACK) ----------------
 * ack may be NULL. A non-OK ACK status returns SNC_EDEVICE with ack filled. */
/* SET_BRIGHTNESS (sled 4.1): one dimmer for the whole output, applied in every
 * mode; the device scales every channel by value/255, so 255 is unchanged and
 * 0 is dark. Live: snc_get_status reports it. */
SNC_API int snc_set_brightness(snc_device *dev, uint8_t value, snc_ack *ack, uint32_t timeout_ms);
/* SET_FPS (sled 4.1): the device's configured output frame rate, 1-255. A
 * device answers 0 with INVALID_ARG, so fps 0 returns SNC_EDEVICE. */
SNC_API int snc_set_fps(snc_device *dev, uint8_t fps, snc_ack *ack, uint32_t timeout_ms);
/* wire_mode: any byte 0-255 goes out unchanged; the device refuses a mode it does not have (sled 4.3). */
SNC_API int snc_set_mode(snc_device *dev, uint8_t wire_mode, snc_ack *ack, uint32_t timeout_ms);
/* ON and OFF (sled 4.1): turn the device's output on or off. The state at
 * start-up is the device's choice, and the output may also go off for a reason
 * of the device's own; snc_get_status and snc_get_mode report it as
 * output_enabled. */
SNC_API int snc_power_on(snc_device *dev, snc_ack *ack, uint32_t timeout_ms);
SNC_API int snc_power_off(snc_device *dev, snc_ack *ack, uint32_t timeout_ms);
/* NTP_SERVER gets no ACK. Sent only if DEVICE_INFO lists the "pts" capability,
 * otherwise SNC_ENOTSUP and nothing is sent. addr_type: 1 name, 4 IPv4 (4
 * bytes), 6 IPv6 (16 bytes). Returns SNC_OK once the send is accepted. It has no
 * timeout argument: it waits up to an internal 2000 ms, including time queued behind
 * other calls on the device, and returns SNC_ETIMEOUT if the send is not accepted by
 * then. */
SNC_API int snc_set_ntp_server(snc_device *dev, uint8_t addr_type, const uint8_t *addr,
                               uint8_t addr_len, uint16_t port);

/* ---- pixel frames (never blocks) ----------------------------------------- */
/* px: len bytes at 4 bytes per pixel.
 * Returns SNC_OK (queued), SNC_EBUSY (mailbox occupied, nothing queued),
 * SNC_EARG (len not a nonzero multiple of 4, or above strips*leds*4),
 * SNC_ETOO_LARGE, SNC_ENOTSUP (the device does not advertise pixel), or a session
 * error. not_after_ns == 0 means no deadline. */
SNC_API int snc_push_frame(snc_device *dev, uint64_t frame_no, const uint8_t *px, size_t len,
                           int64_t not_before_ns, int64_t not_after_ns);
/* The largest len snc_push_frame accepts from this device right now: the smaller of
 * strips*leds*4 and what fits the device envelope and the session after the 28-byte
 * frame header, rounded down to a multiple of 4. 0 means no frame fits.
 * From the moment snc_connect or snc_reconnect returns SNC_OK it describes that
 * session: SNC_OK and the limit, or the session error if the session has already
 * ended. The limit can change across snc_reconnect; query it again. Never blocks.
 * Returns SNC_OK and writes *max_len, SNC_EARG (dev or max_len NULL), SNC_ENOTSUP (no pixel), or the
 * session error snc_push_frame would return now (*max_len untouched). */
SNC_API int snc_frame_max_len(snc_device *dev, size_t *max_len);
/* 1 if the device's frame slot is occupied (snc_push_frame would return SNC_EBUSY), 0 if it
 * is free, or the error snc_push_frame would return now. Never blocks. Only pushers fill the
 * slot, so for a single pushing thread a free slot stays free until that thread pushes: a
 * display drops a frame for every device (sled 6.4.5) by checking every device first. */
SNC_API int snc_frame_busy(snc_device *dev);
/* not_before = real_ns + min(lead_ns, 1 s); not_after = window_ns ? not_before + window_ns : 0.
 * If the host real-time clock reads 0, both are 0. A negative lead_ns or window_ns
 * returns SNC_EARG; sums that would pass INT64_MAX saturate at INT64_MAX. */
SNC_API int snc_frame_times(snc_ctx *ctx, int64_t lead_ns, int64_t window_ns,
                            int64_t *not_before_ns, int64_t *not_after_ns);

/* ---- raw request ---------------------------------------------------------
 * Send any message kind. flags: SNC_PAD or SNC_COMPRESS (not both, else
 * SNC_EARG), plus SNC_NO_REPLY (required for PIXEL_FRAME and NTP_SERVER, which
 * get no ACK). Neither PAD nor COMPRESS sends the body as is. A SNC_PAD body is sent unpadded when it is above 512 octets or its padding
 * class would exceed the device's envelope. PIXEL_FRAME (0x00)
 * or NTP_SERVER (0x0B) without SNC_NO_REPLY, and, without SNC_NO_REPLY, an expect_kind
 * equal to the ACK kind (0x80) or an ack whose struct_size is too small, return
 * SNC_EARG with nothing sent. With SNC_NO_REPLY, expect_kind,
 * on_typed and ack are ignored. Otherwise waits for the ACK of this message. If expect_kind is
 * nonzero, the latest typed response of that kind is passed to on_typed (on the
 * I/O thread) before the call returns; an OK ACK without one gives SNC_EPROTO.
 * A typed reply longer than SNC_MAX_TYPED_REPLY bytes gives SNC_EPROTO here; the library's own queries decode the first SNC_MAX_TYPED_REPLY bytes of such a reply.
 * ack may be NULL.
 * snc_request checks none of the advertised-capability rules: it will send PIXEL_FRAME to a device without "pixel" and NTP_SERVER to one without "pts" (both forbidden, sled 1.4 and 4.2, with no probe exception), and the caller must not. A probe (sled 7.1) is an unknown kind sent to learn whether the device supports it. Kinds 0x60-0x7F are private (sled 7.8): send one only to a device that advertises the x- capability that defines it; a private kind is never a probe. */
SNC_API int snc_request(snc_device *dev, uint8_t kind, const uint8_t *body, size_t len,
                        uint32_t flags, uint8_t expect_kind, snc_reply_fn on_typed, void *ud,
                        snc_ack *ack, uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* SNC_SHIELDNET_CLIENT_H */
