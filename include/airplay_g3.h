/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Copyright (C) 2026 airplay-g3 contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AIRPLAY_G3_H
#define AIRPLAY_G3_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "airplay_sink.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AP_DEFAULT_NAME   "DJI Goggles 3"
#define AP_DEFAULT_PORT   7000
#define AP_DEFAULT_WIDTH  1920
#define AP_DEFAULT_HEIGHT 1080
#define AP_DEFAULT_FPS    60
#define AP_DEFAULT_MODEL  "AppleTV3,2"
#define AP_DEFAULT_SRCVERS "220.68"
#define AP_DEFAULT_PI     "b08f5a79-db29-4384-b456-a4784d9e6055"
#define AP_DEFAULT_FEATURES_STR "0x5A7FFFF7,0x1E"
#define AP_DEFAULT_FEATURES_U64 0x1E5A7FFFF7ULL

typedef struct {
    const char *name;        /* Default: "DJI Goggles 3" */
    uint8_t mac[6];          /* Device ID / MAC address */
    uint32_t ipv4_be;        /* Advertised IPv4 in network byte order (0 = auto/loopback) */
    uint16_t rtsp_port;      /* RTSP/HTTP listen port (0 = ephemeral) */
    uint16_t mirror_port;    /* Mirror video TCP port (0 = ephemeral) */
    uint16_t timing_port;    /* NTP timing UDP port (0 = ephemeral) */
    uint32_t width;          /* Advertised display width */
    uint32_t height;         /* Advertised display height */
    uint32_t fps;            /* Advertised max FPS */
    bool enable_mdns;        /* Enable UDP 5353 mDNS responder */
    bool once;               /* Exit after first completed session */
    uint64_t max_frames;     /* Optional stop after N video frames (0 = unlimited) */
    int log_level;           /* 0=err, 1=info, 2=dbg */
} airplay_config_t;

typedef struct ap_server ap_server_t;

void ap_config_defaults(airplay_config_t *cfg);

ap_server_t *ap_server_init(const airplay_config_t *cfg, const airplay_video_sink_t *sink);
int ap_server_run(ap_server_t *srv);
void ap_server_stop(ap_server_t *srv);
void ap_server_destroy(ap_server_t *srv);
uint16_t ap_server_get_rtsp_port(const ap_server_t *srv);
uint16_t ap_server_get_mirror_port(const ap_server_t *srv);
uint16_t ap_server_get_timing_port(const ap_server_t *srv);

/* Built-in sinks */
typedef struct ap_sink_file ap_sink_file_t;
ap_sink_file_t *ap_sink_file_init(const char *path, airplay_video_sink_t *out_sink);
uint64_t ap_sink_file_get_frames(const ap_sink_file_t *sf);
uint64_t ap_sink_file_get_bytes(const ap_sink_file_t *sf);
void ap_sink_file_close(ap_sink_file_t *sf);

typedef struct {
    uint64_t frames;
    uint64_t idr_frames;
    uint64_t bytes;
    uint64_t config_events;
    uint64_t sessions_ended;
} ap_sink_null_stats_t;

typedef struct ap_sink_null ap_sink_null_t;
ap_sink_null_t *ap_sink_null_init(airplay_video_sink_t *out_sink);
ap_sink_null_stats_t ap_sink_null_get_stats(const ap_sink_null_t *sn);
void ap_sink_null_close(ap_sink_null_t *sn);

#ifdef __cplusplus
}
#endif

#endif /* AIRPLAY_G3_H */
