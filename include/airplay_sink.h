/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Copyright (C) 2026 airplay-g3 contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AIRPLAY_SINK_H
#define AIRPLAY_SINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    const uint8_t *sps; /* Annex-B (starts with 00 00 00 01) */
    size_t sps_len;
    const uint8_t *pps; /* Annex-B (starts with 00 00 00 01) */
    size_t pps_len;
} airplay_video_config_t;

typedef struct {
    void *ctx;
    int (*on_video_config)(void *ctx, const airplay_video_config_t *cfg);
    int (*on_h264_au)(void *ctx,
                      const uint8_t *data,
                      size_t len,
                      uint64_t pts_us,
                      bool is_idr);
    void (*on_session_end)(void *ctx);
} airplay_video_sink_t;

#ifdef __cplusplus
}
#endif

#endif /* AIRPLAY_SINK_H */
