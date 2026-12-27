/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Pure C99 FIPS-197 AES-128 block cipher and streaming CTR mode.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AP_AES128_CTR_H
#define AP_AES128_CTR_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t rk[44];
    uint8_t ctr[16];
    uint8_t ks[16];
    size_t ks_pos;
} ap_aes128_ctr_t;

void ap_aes128_expand_key(uint32_t rk[44], const uint8_t key[16]);
void ap_aes128_encrypt_block(const uint32_t rk[44], const uint8_t in[16], uint8_t out[16]);

void ap_aes128_ctr_init(ap_aes128_ctr_t *ctx, const uint8_t key[16], const uint8_t iv[16]);
void ap_aes128_ctr_crypt(ap_aes128_ctr_t *ctx, const uint8_t *in, uint8_t *out, size_t len);
void ap_aes128_ctr_clear(ap_aes128_ctr_t *ctx);

#endif /* AP_AES128_CTR_H */
