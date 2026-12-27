/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Copyright (C) 2026 airplay-g3 contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AP_CRYPTO_H
#define AP_CRYPTO_H

#include "aes128_ctr.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AP_ED25519_PK_LEN   32
#define AP_ED25519_SK_LEN   64
#define AP_ED25519_SIG_LEN  64
#define AP_X25519_KEY_LEN   32
#define AP_SHA512_LEN       64
#define AP_AES_KEY_LEN      16
#define AP_AES_IV_LEN       16

typedef struct {
    uint8_t ed_sk[AP_ED25519_SK_LEN];
    uint8_t ed_pk[AP_ED25519_PK_LEN];
} ap_identity_t;

typedef struct {
    ap_identity_t id;
    uint8_t client_ed_pk[AP_ED25519_PK_LEN];
    uint8_t client_x_pk[AP_X25519_KEY_LEN];
    uint8_t our_x_sk[AP_X25519_KEY_LEN];
    uint8_t our_x_pk[AP_X25519_KEY_LEN];
    uint8_t ecdh_secret[AP_X25519_KEY_LEN];
    ap_aes128_ctr_t verify_ctr;
    bool handshake_started;
    bool verified;
} ap_pairing_t;

void ap_sha512(const uint8_t *in, size_t len, uint8_t out[AP_SHA512_LEN]);
void ap_sha512_2(const uint8_t *a, size_t alen,
                 const uint8_t *b, size_t blen,
                 uint8_t out[AP_SHA512_LEN]);

void ap_identity_from_mac(ap_identity_t *id, const uint8_t mac[6]);

void ap_pairing_init(ap_pairing_t *p, const ap_identity_t *id);
void ap_pairing_reset(ap_pairing_t *p);
void ap_pairing_clear(ap_pairing_t *p);

/* POST /pair-setup (transient): returns 32-byte server Ed25519 public key */
void ap_pairing_setup(const ap_pairing_t *p, uint8_t out_pk[AP_ED25519_PK_LEN]);

/* POST /pair-verify step 1: req is 68 bytes ([1,0,0,0] || client_x_pk || client_ed_pk)
 * out is 96 bytes (our_x_pk || enc_sig) */
int ap_pairing_verify_step1(ap_pairing_t *p, const uint8_t req[68], uint8_t out[96]);

/* POST /pair-verify step 2: req is 68 bytes ([0,0,0,0] || client_enc_sig) */
int ap_pairing_verify_step2(ap_pairing_t *p, const uint8_t req[68]);

/* eaes_key = SHA-512(aeskey16 || ecdh_secret32)[0..15] */
void ap_derive_eaes_key(const uint8_t aeskey16[16],
                        const uint8_t ecdh_secret32[32],
                        uint8_t out16[16]);

/* video_key = SHA-512("AirPlayStreamKey" + decimal(id) || eaeskey16)[0..15]
 * video_iv  = SHA-512("AirPlayStreamIV"  + decimal(id) || eaeskey16)[0..15] */
void ap_derive_mirror_keys(const uint8_t eaeskey16[16],
                           uint64_t stream_conn_id,
                           uint8_t video_key16[16],
                           uint8_t video_iv16[16]);

#endif /* AP_CRYPTO_H */
