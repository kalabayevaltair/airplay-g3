/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Null video sink (zero disk writes, stats only).
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "airplay_g3.h"

#include <stdlib.h>

struct ap_sink_null {
    ap_sink_null_stats_t stats;
};

static int sink_null_on_config(void *ctx, const airplay_video_config_t *cfg)
{
    ap_sink_null_t *sn = (ap_sink_null_t *)ctx;
    (void)cfg;
    sn->stats.config_events++;
    return 0;
}

static int sink_null_on_au(void *ctx,
                           const uint8_t *data,
                           size_t len,
                           uint64_t pts_us,
                           bool is_idr)
{
    ap_sink_null_t *sn = (ap_sink_null_t *)ctx;
    (void)data;
    (void)pts_us;
    sn->stats.frames++;
    if (is_idr) sn->stats.idr_frames++;
    sn->stats.bytes += (uint64_t)len;
    return 0;
}

static void sink_null_on_end(void *ctx)
{
    ap_sink_null_t *sn = (ap_sink_null_t *)ctx;
    sn->stats.sessions_ended++;
}

ap_sink_null_t *ap_sink_null_init(airplay_video_sink_t *out_sink)
{
    ap_sink_null_t *sn;
    if (!out_sink) return NULL;
    sn = (ap_sink_null_t *)calloc(1, sizeof(*sn));
    if (!sn) return NULL;

    out_sink->ctx = sn;
    out_sink->on_video_config = sink_null_on_config;
    out_sink->on_h264_au = sink_null_on_au;
    out_sink->on_session_end = sink_null_on_end;
    return sn;
}

ap_sink_null_stats_t ap_sink_null_get_stats(const ap_sink_null_t *sn)
{
    ap_sink_null_stats_t z = {0};
    return sn ? sn->stats : z;
}

void ap_sink_null_close(ap_sink_null_t *sn)
{
    free(sn);
}
