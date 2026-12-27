/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * File H.264 Annex-B video sink.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "airplay_g3.h"

#include <stdio.h>
#include <stdlib.h>

struct ap_sink_file {
    FILE *fp;
    uint64_t frames;
    uint64_t bytes;
};

static int sink_file_on_config(void *ctx, const airplay_video_config_t *cfg)
{
    (void)ctx;
    (void)cfg;
    return 0;
}

static int sink_file_on_au(void *ctx,
                           const uint8_t *data,
                           size_t len,
                           uint64_t pts_us,
                           bool is_idr)
{
    ap_sink_file_t *sf = (ap_sink_file_t *)ctx;
    (void)pts_us;
    (void)is_idr;
    if (!sf || !sf->fp) return -1;
    if (len > 0 && fwrite(data, 1, len, sf->fp) != len) {
        return -1;
    }
    sf->frames++;
    sf->bytes += (uint64_t)len;
    return 0;
}

static void sink_file_on_end(void *ctx)
{
    ap_sink_file_t *sf = (ap_sink_file_t *)ctx;
    if (sf && sf->fp) {
        fflush(sf->fp);
    }
}

ap_sink_file_t *ap_sink_file_init(const char *path, airplay_video_sink_t *out_sink)
{
    ap_sink_file_t *sf;
    FILE *fp;

    if (!path || !out_sink) return NULL;
    fp = fopen(path, "wb");
    if (!fp) return NULL;

    sf = (ap_sink_file_t *)calloc(1, sizeof(*sf));
    if (!sf) {
        fclose(fp);
        return NULL;
    }
    sf->fp = fp;

    out_sink->ctx = sf;
    out_sink->on_video_config = sink_file_on_config;
    out_sink->on_h264_au = sink_file_on_au;
    out_sink->on_session_end = sink_file_on_end;
    return sf;
}

uint64_t ap_sink_file_get_frames(const ap_sink_file_t *sf)
{
    return sf ? sf->frames : 0;
}

uint64_t ap_sink_file_get_bytes(const ap_sink_file_t *sf)
{
    return sf ? sf->bytes : 0;
}

void ap_sink_file_close(ap_sink_file_t *sf)
{
    if (!sf) return;
    if (sf->fp) {
        fclose(sf->fp);
        sf->fp = NULL;
    }
    free(sf);
}
