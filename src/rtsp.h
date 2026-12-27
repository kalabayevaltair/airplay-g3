/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Minimal RTSP/HTTP request parser and response writer.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AP_RTSP_H
#define AP_RTSP_H

#include <stddef.h>
#include <stdint.h>

#define AP_RTSP_MAX_HDRS     32
#define AP_RTSP_MAX_REQ_BUF  16384
#define AP_RTSP_MAX_RESP_BUF 16384

typedef struct {
    const char *name;
    size_t name_len;
    const char *value;
    size_t value_len;
} ap_rtsp_hdr_t;

typedef struct {
    char method[32];
    char uri[128];
    char proto[16];
    ap_rtsp_hdr_t hdrs[AP_RTSP_MAX_HDRS];
    size_t hdr_count;
    size_t content_length;
    const uint8_t *body;
    size_t total_len; /* Total bytes consumed from input buffer */
} ap_rtsp_req_t;

/* Parse one complete RTSP/HTTP request from buf[0..len-1].
 * Returns: 1 = parsed, 0 = need more bytes, -1 = malformed. */
int ap_rtsp_parse(const uint8_t *buf, size_t len, ap_rtsp_req_t *req);

/* Case-insensitive header lookup; returns NULL if absent. */
const char *ap_rtsp_get_hdr(const ap_rtsp_req_t *req, const char *name, size_t *out_len);

/* Convenience helper to format an RTSP/1.0 response into out[0..cap-1]. */
int ap_rtsp_build_resp(uint8_t *out, size_t cap,
                       int status, const char *reason,
                       const char *cseq,
                       const char *content_type,
                       const uint8_t *body, size_t body_len,
                       const char *extra_hdrs,
                       size_t *out_len);

#endif /* AP_RTSP_H */
