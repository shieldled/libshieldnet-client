/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * A scripted ShieldLED device for the connection tests: the real sn_device, sn_session and
 * sn_agent over a UDP socket, with a stub shieldnet_device_ops_t. Requests are counted by
 * kind from the ACK the device sends for them.
 */
#ifndef FAKE_DEVICE_H
#define FAKE_DEVICE_H

#include <stddef.h>
#include <stdint.h>

typedef struct fake_dev fake_dev;

typedef struct {
    uint8_t  psk[32];
    uint8_t  device_id[8];
    uint8_t  bind_ip[4];    /* all zero: 127.0.0.1 */
    uint16_t strips, leds;  /* 0: 2 x 10 */
    uint8_t  bpp;           /* 0: 3 */
    uint32_t envelope;      /* 0: 8256 */
    int      use_ext;       /* set by fake_cfg_use_ext */
} fake_cfg;

/* Give the device a fake extension: capability x-test, private kind 0x60 ACKed OK, mode 2
 * accepted. Call it before fake_start, never after (the agent thread reads the ops). */
void fake_cfg_use_ext(fake_cfg *c);

fake_dev *fake_start(const fake_cfg *cfg);
void fake_stop(fake_dev *f);
uint16_t fake_port(fake_dev *f);

/* Datagrams read off the socket, and requests acknowledged, by kind. */
int fake_datagrams(fake_dev *f);
int fake_requests(fake_dev *f, uint8_t kind);

/* While silent the device reads and discards every datagram. */
void fake_set_silent(fake_dev *f, int silent);
/* Send an ACK for an unrelated message before every typed reply. */
void fake_set_stale_ack(fake_dev *f, int on);
/* Replace the status byte of every ACK for this original kind (status 0: off). */
void fake_set_ack_status(fake_dev *f, uint8_t orig_kind, uint8_t status);
/* Drop every typed (non-ACK) reply. */
void fake_set_omit_typed(fake_dev *f, int on);
/* Sleep ms between promoting a new session and telling the agent thread (0: off). */
void fake_set_promo_delay(fake_dev *f, int ms);
/* Send the typed reply, then an ACK for another message, then the request's own ACK. */
void fake_set_stale_typed(fake_dev *f, int on);
/* Send each typed reply twice; the first copy differs from the second in its last byte. */
void fake_set_double_typed(fake_dev *f, int on);
/* After each ACK, send the preceding typed reply again with its last byte flipped. */
void fake_set_trailing_typed(fake_dev *f, int on);
/* Send an unsolicited message of this kind before every ACK (0: off). */
void fake_set_unsolicited(fake_dev *f, int kind);
/* The mode and output state GET_STATUS / GET_MODE report (defaults: mode 1, output on).
 * SET_MODE stores its mode; SET_MODE with a mode error set NACKs and stores nothing.
 * Power ON/OFF do not change the output state; only fake_set_output does. */
void fake_set_mode(fake_dev *f, uint8_t mode);
void fake_set_output(fake_dev *f, int on);
void fake_set_mode_err(fake_dev *f, int err);
int fake_mode(fake_dev *f);

/* Messages dispatched by the device, by kind, whether or not they get an ACK. */
int fake_raw(fake_dev *f, uint8_t kind);
/* The order they arrived in: fake_log_kind(f, i) is the kind of the i-th, or -1. */
int fake_log_len(fake_dev *f);
int fake_log_kind(fake_dev *f, int i);
/* The latest message of a kind: decrypted, decompressed, unpadded payload, the header's
 * message_type (bit 31 = compressed), the ciphertext size on the wire (plaintext + 16) and
 * original_size. Returns 0 if none arrived or it does not fit cap. */
int fake_last(fake_dev *f, uint8_t kind, uint8_t *body, size_t cap, size_t *len,
              uint32_t *message_type, uint32_t *wire_size, uint32_t *original_size);

/* Call fn(ud, payload, len) on the device's thread for every PIXEL_FRAME it receives. */
void fake_set_pixel_sink(fake_dev *f, void (*fn)(void *, const uint8_t *, size_t), void *ud);

/* Send n 24-byte junk datagrams to the last client that sent an envelope datagram. */
void fake_send_junk(fake_dev *f, int n);
/* Send it one junk datagram of len octets, at most 65507. Non-zero iff it was sent whole. */
int fake_send_junk_len(fake_dev *f, size_t len);

/* Replace the body of every reply of this kind. len 0 clears the script. */
void fake_script_response(fake_dev *f, uint8_t kind, const uint8_t *body, size_t len);

#endif
