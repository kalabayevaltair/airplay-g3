/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * CLI entry point.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "airplay_g3.h"
#include "util.h"

#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ap_server_t *g_srv = NULL;

static void on_signal(int sig)
{
    (void)sig;
    if (g_srv) {
        ap_server_stop(g_srv);
    }
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --name <str>         Device name in mDNS (default: \"%s\")\n"
            "  --port <num>         RTSP/HTTP port (default: %d)\n"
            "  --mirror-port <num>  Mirror video TCP port (default: ephemeral)\n"
            "  --mac <addr>         MAC address AA:BB:CC:DD:EE:FF\n"
            "  --ip <ipv4>          Advertised IPv4 address\n"
            "  --out-h264 <path>    Write Annex-B H.264 stream to file\n"
            "  --null-sink          Discard decoded AUs (zero disk writes)\n"
            "  --no-mdns            Disable UDP 5353 mDNS responder\n"
            "  --once               Exit after first completed session\n"
            "  --max-frames <num>   Stop after N received frames\n"
            "  --verbose            Enable debug logging\n"
            "  --help               Show this help\n",
            prog, AP_DEFAULT_NAME, AP_DEFAULT_PORT);
}

int main(int argc, char **argv)
{
    airplay_config_t cfg;
    airplay_video_sink_t sink;
    ap_sink_file_t *sf = NULL;
    ap_sink_null_t *sn = NULL;
    const char *out_path = NULL;
    bool use_null = false;
    int i, rc;

    ap_config_defaults(&cfg);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            cfg.name = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            cfg.rtsp_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--mirror-port") == 0 && i + 1 < argc) {
            cfg.mirror_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--mac") == 0 && i + 1 < argc) {
            if (ap_parse_mac(argv[++i], cfg.mac) != 0) {
                fprintf(stderr, "Invalid --mac value\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
            struct in_addr addr;
            if (inet_pton(AF_INET, argv[++i], &addr) != 1) {
                fprintf(stderr, "Invalid --ip value\n");
                return 2;
            }
            cfg.ipv4_be = addr.s_addr;
        } else if (strcmp(argv[i], "--out-h264") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--null-sink") == 0) {
            use_null = true;
        } else if (strcmp(argv[i], "--no-mdns") == 0) {
            cfg.enable_mdns = false;
        } else if (strcmp(argv[i], "--once") == 0) {
            cfg.once = true;
        } else if (strcmp(argv[i], "--max-frames") == 0 && i + 1 < argc) {
            cfg.max_frames = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--verbose") == 0) {
            cfg.log_level = AP_LOG_DBG;
        } else if (strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (out_path && !use_null) {
        sf = ap_sink_file_init(out_path, &sink);
        if (!sf) {
            fprintf(stderr, "Failed to open output file: %s\n", out_path);
            return 1;
        }
    } else {
        sn = ap_sink_null_init(&sink);
        if (!sn) {
            fprintf(stderr, "Failed to initialize null sink\n");
            return 1;
        }
    }

    g_srv = ap_server_init(&cfg, &sink);
    if (!g_srv) {
        ap_sink_file_close(sf);
        ap_sink_null_close(sn);
        return 1;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    rc = ap_server_run(g_srv);

    if (sf) {
        AP_INFO("main", "wrote %llu frames (%llu bytes) to %s",
                (unsigned long long)ap_sink_file_get_frames(sf),
                (unsigned long long)ap_sink_file_get_bytes(sf),
                out_path);
    } else if (sn) {
        ap_sink_null_stats_t st = ap_sink_null_get_stats(sn);
        AP_INFO("main", "null sink stats: frames=%llu idr=%llu bytes=%llu configs=%llu",
                (unsigned long long)st.frames,
                (unsigned long long)st.idr_frames,
                (unsigned long long)st.bytes,
                (unsigned long long)st.config_events);
    }

    ap_server_destroy(g_srv);
    g_srv = NULL;
    ap_sink_file_close(sf);
    ap_sink_null_close(sn);
    return (rc == 0) ? 0 : 1;
}
