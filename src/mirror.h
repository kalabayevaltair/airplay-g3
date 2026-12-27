/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Mirror video stream state machine (static 2 MiB frame buffer, zero per-frame malloc).
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AP_MIRROR_H
#define AP_MIRROR_H

#include "aes128_ctr.h"
#include "airplay_sink.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AP_MIRROR_HDR_LEN      128
#define AP_MIRROR_HEADROOM     512
#define AP_MIRROR_MAX_PAYLOAD  (2 * 1024 * 1024)

typedef enum {
    AP_MIRROR_STATE_HDR = 0,
    AP_MIRROR_STATE_PAYLOAD
} ap_mirror_state_t;

typedef struct {
    ap_aes128_ctr_t aes_ctr;
    bool aes_ready;

    ap_mirror_state_t state;
    uint8_t hdr[AP_MIRROR_HDR_LEN];
    size_t hdr_pos;

    uint32_t payload_size;
    uint8_t payload_type;
    uint64_t pts_us;
    size_t payload_pos;

    uint32_t width;
    uint32_t height;
    uint32_t fps;

    /* Cached Annex-B SPS + PPS */
    uint8_t sps_buf[256];
    size_t sps_len;
    uint8_t pps_buf[256];
    size_t pps_len;
    uint8_t sps_pps_buf[AP_MIRROR_HEADROOM];
    size_t sps_pps_len;
    bool pending_sps_pps;

    /* Static frame buffer: headroom precedes payload so SPS/PPS prepend is zero-copy */
    uint8_t frame_buf[AP_MIRROR_HEADROOM + AP_MIRROR_MAX_PAYLOAD];

    uint64_t frames_out;
    uint64_t idr_frames;
    uint64_t bad_packets;

    const airplay_video_sink_t *sink;
} ap_mirror_t;

void ap_mirror_init(ap_mirror_t *mr, const airplay_video_sink_t *sink,
                    uint32_t width, uint32_t height, uint32_t fps);
void ap_mirror_reset_session(ap_mirror_t *mr);
void ap_mirror_set_keys(ap_mirror_t *mr, const uint8_t key[16], const uint8_t iv[16]);

/* Feed arbitrary bytes from the mirror TCP stream.
 * Returns 0 on success, -1 on fatal protocol error (oversized payload, etc.). */
int ap_mirror_feed(ap_mirror_t *mr, const uint8_t *data, size_t len);

#endif /* AP_MIRROR_H */
