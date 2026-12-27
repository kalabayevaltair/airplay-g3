/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * FairPlay SAP v3 wrapper header.
 *
 * Adapted from UxPlay/RPiPlay fairplay_playfair.c:
 * Copyright (C) 2018 Juho Vähä-Herttua
 * Copyright (C) 2026 airplay-g3 contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AP_FAIRPLAY_H
#define AP_FAIRPLAY_H

#include <stdint.h>

typedef struct {
    uint8_t keymsg[164];
    int have_keymsg;
} ap_fairplay_t;

void ap_fairplay_init(ap_fairplay_t *fp);
void ap_fairplay_clear(ap_fairplay_t *fp);

int ap_fairplay_setup(ap_fairplay_t *fp, const uint8_t req[16], uint8_t res[142]);
int ap_fairplay_handshake(ap_fairplay_t *fp, const uint8_t req[164], uint8_t res[32]);
int ap_fairplay_decrypt(const ap_fairplay_t *fp, const uint8_t ekey[72], uint8_t out_key[16]);

#endif /* AP_FAIRPLAY_H */
