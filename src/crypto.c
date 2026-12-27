/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Copyright (C) 2026 airplay-g3 contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "crypto.h"
#include "util.h"

#include "monocypher.h"
#include "monocypher-ed25519.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define PV_SALT_KEY "Pair-Verify-AES-Key"
#define PV_SALT_IV  "Pair-Verify-AES-IV"
#define ID_SALT     "airplay-g3-ed25519-v1"

void ap_sha512(const uint8_t *in, size_t len, uint8_t out[AP_SHA512_LEN])
{
    crypto_sha512(out, in, len);
}

void ap_sha512_2(const uint8_t *a, size_t alen,
                 const uint8_t *b, size_t blen,
                 uint8_t out[AP_SHA512_LEN])
{
    crypto_sha512_ctx ctx;
    crypto_sha512_init(&ctx);
    if (alen > 0) crypto_sha512_update(&ctx, a, alen);
    if (blen > 0) crypto_sha512_update(&ctx, b, blen);
    crypto_sha512_final(&ctx, out);
    ap_zero_mem(&ctx, sizeof(ctx));
}

void ap_identity_from_mac(ap_identity_t *id, const uint8_t mac[6])
{
    uint8_t digest[AP_SHA512_LEN];
    uint8_t seed[32];

    ap_sha512_2((const uint8_t *)ID_SALT, strlen(ID_SALT), mac, 6, digest);
    memcpy(seed, digest, sizeof(seed));
    /* Monocypher wipes `seed` in place */
    crypto_ed25519_key_pair(id->ed_sk, id->ed_pk, seed);
    ap_zero_mem(digest, sizeof(digest));
}

void ap_pairing_init(ap_pairing_t *p, const ap_identity_t *id)
{
    memset(p, 0, sizeof(*p));
    p->id = *id;
}

void ap_pairing_reset(ap_pairing_t *p)
{
    ap_identity_t saved = p->id;
    ap_aes128_ctr_clear(&p->verify_ctr);
    ap_zero_mem(p, sizeof(*p));
    p->id = saved;
}

void ap_pairing_clear(ap_pairing_t *p)
{
    ap_aes128_ctr_clear(&p->verify_ctr);
    ap_zero_mem(p, sizeof(*p));
}

void ap_pairing_setup(const ap_pairing_t *p, uint8_t out_pk[AP_ED25519_PK_LEN])
{
    memcpy(out_pk, p->id.ed_pk, AP_ED25519_PK_LEN);
}

int ap_pairing_verify_step1(ap_pairing_t *p, const uint8_t req[68], uint8_t out[96])
{
    uint8_t sig_msg[64];
    uint8_t sig[64];
    uint8_t h_key[AP_SHA512_LEN];
    uint8_t h_iv[AP_SHA512_LEN];
    uint8_t key[AP_AES_KEY_LEN];
    uint8_t iv[AP_AES_IV_LEN];

    if (req[0] != 1) {
        return -1;
    }

    ap_pairing_reset(p);
    memcpy(p->client_x_pk, req + 4, AP_X25519_KEY_LEN);
    memcpy(p->client_ed_pk, req + 4 + AP_X25519_KEY_LEN, AP_ED25519_PK_LEN);

    if (ap_random_bytes(p->our_x_sk, AP_X25519_KEY_LEN) != 0) {
        return -2;
    }
    crypto_x25519_public_key(p->our_x_pk, p->our_x_sk);
    crypto_x25519(p->ecdh_secret, p->our_x_sk, p->client_x_pk);

    /* Sign our_x_pk || client_x_pk */
    memcpy(sig_msg, p->our_x_pk, AP_X25519_KEY_LEN);
    memcpy(sig_msg + AP_X25519_KEY_LEN, p->client_x_pk, AP_X25519_KEY_LEN);
    crypto_ed25519_sign(sig, p->id.ed_sk, sig_msg, sizeof(sig_msg));

    /* Derive Pair-Verify AES-128-CTR key and IV */
    ap_sha512_2((const uint8_t *)PV_SALT_KEY, strlen(PV_SALT_KEY),
                p->ecdh_secret, AP_X25519_KEY_LEN, h_key);
    ap_sha512_2((const uint8_t *)PV_SALT_IV, strlen(PV_SALT_IV),
                p->ecdh_secret, AP_X25519_KEY_LEN, h_iv);
    memcpy(key, h_key, sizeof(key));
    memcpy(iv, h_iv, sizeof(iv));

    /* Encrypt signature; keep CTR state (now at byte offset 64) for step 2 */
    ap_aes128_ctr_init(&p->verify_ctr, key, iv);
    memcpy(out, p->our_x_pk, AP_X25519_KEY_LEN);
    ap_aes128_ctr_crypt(&p->verify_ctr, sig, out + AP_X25519_KEY_LEN, sizeof(sig));

    ap_zero_mem(h_key, sizeof(h_key));
    ap_zero_mem(h_iv, sizeof(h_iv));
    ap_zero_mem(key, sizeof(key));
    ap_zero_mem(iv, sizeof(iv));
    ap_zero_mem(sig, sizeof(sig));

    p->handshake_started = true;
    p->verified = false;
    return 0;
}

int ap_pairing_verify_step2(ap_pairing_t *p, const uint8_t req[68])
{
    uint8_t sig[AP_ED25519_SIG_LEN];
    uint8_t sig_msg[64];

    if (!p->handshake_started || req[0] != 0) {
        return -1;
    }

    /* Continue the SAME AES-128-CTR stream from step 1 (offset 64 bytes) */
    ap_aes128_ctr_crypt(&p->verify_ctr, req + 4, sig, AP_ED25519_SIG_LEN);

    memcpy(sig_msg, p->client_x_pk, AP_X25519_KEY_LEN);
    memcpy(sig_msg + AP_X25519_KEY_LEN, p->our_x_pk, AP_X25519_KEY_LEN);

    /* Monocypher returns 0 on valid signature, -1 on invalid */
    if (crypto_ed25519_check(sig, p->client_ed_pk, sig_msg, sizeof(sig_msg)) != 0) {
        ap_zero_mem(sig, sizeof(sig));
        return -2;
    }

    ap_zero_mem(sig, sizeof(sig));
    p->verified = true;
    return 0;
}

void ap_derive_eaes_key(const uint8_t aeskey16[16],
                        const uint8_t ecdh_secret32[32],
                        uint8_t out16[16])
{
    uint8_t digest[AP_SHA512_LEN];
    ap_sha512_2(aeskey16, 16, ecdh_secret32, 32, digest);
    memcpy(out16, digest, 16);
    ap_zero_mem(digest, sizeof(digest));
}

void ap_derive_mirror_keys(const uint8_t eaeskey16[16],
                           uint64_t stream_conn_id,
                           uint8_t video_key16[16],
                           uint8_t video_iv16[16])
{
    char prefix[64];
    uint8_t digest[AP_SHA512_LEN];
    int n;

    n = snprintf(prefix, sizeof(prefix), "AirPlayStreamKey%" PRIu64, stream_conn_id);
    ap_sha512_2((const uint8_t *)prefix, (size_t)n, eaeskey16, 16, digest);
    memcpy(video_key16, digest, 16);

    n = snprintf(prefix, sizeof(prefix), "AirPlayStreamIV%" PRIu64, stream_conn_id);
    ap_sha512_2((const uint8_t *)prefix, (size_t)n, eaeskey16, 16, digest);
    memcpy(video_iv16, digest, 16);

    ap_zero_mem(digest, sizeof(digest));
}
