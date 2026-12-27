/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Minimal RTSP/HTTP request parser and response writer.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "rtsp.h"
#include "util.h"
#include "airplay_g3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t *find_hdr_end(const uint8_t *buf, size_t len)
{
    size_t i;
    if (len < 4) return NULL;
    for (i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return buf + i;
        }
    }
    return NULL;
}

static size_t parse_decimal_len(const char *s, size_t slen)
{
    size_t v = 0, i;
    for (i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == ' ' || c == '\t') continue;
        if (c < '0' || c > '9') return 0;
        if (v > (AP_RTSP_MAX_REQ_BUF * 2) / 10) return AP_RTSP_MAX_REQ_BUF * 2;
        v = v * 10 + (size_t)(c - '0');
    }
    return v;
}

int ap_rtsp_parse(const uint8_t *buf, size_t len, ap_rtsp_req_t *req)
{
    const uint8_t *hdr_end;
    const char *p, *end, *line_end;
    size_t hdr_bytes;

    memset(req, 0, sizeof(*req));
    hdr_end = find_hdr_end(buf, len);
    if (!hdr_end) {
        if (len >= AP_RTSP_MAX_REQ_BUF) return -1;
        return 0;
    }
    hdr_bytes = (size_t)(hdr_end - buf) + 4;

    p = (const char *)buf;
    end = (const char *)hdr_end;

    /* Request line: METHOD URI PROTO */
    line_end = memchr(p, '\r', (size_t)(end - p));
    if (!line_end) line_end = end;
    {
        const char *sp1 = memchr(p, ' ', (size_t)(line_end - p));
        const char *sp2;
        size_t ml, ul, pl;
        if (!sp1) return -1;
        sp2 = memchr(sp1 + 1, ' ', (size_t)(line_end - (sp1 + 1)));
        if (!sp2) return -1;

        ml = (size_t)(sp1 - p);
        ul = (size_t)(sp2 - (sp1 + 1));
        pl = (size_t)(line_end - (sp2 + 1));
        if (ml == 0 || ml >= sizeof(req->method) ||
            ul == 0 || ul >= sizeof(req->uri) ||
            pl == 0 || pl >= sizeof(req->proto)) {
            return -1;
        }
        memcpy(req->method, p, ml);
        req->method[ml] = '\0';
        memcpy(req->uri, sp1 + 1, ul);
        req->uri[ul] = '\0';
        memcpy(req->proto, sp2 + 1, pl);
        req->proto[pl] = '\0';
    }

    p = (line_end < end && line_end + 1 < end && line_end[1] == '\n')
        ? line_end + 2 : end;

    while (p < end) {
        const char *colon;
        const char *vstart;
        size_t vlen;
        line_end = memchr(p, '\r', (size_t)(end - p));
        if (!line_end) line_end = end;

        colon = memchr(p, ':', (size_t)(line_end - p));
        if (colon && req->hdr_count < AP_RTSP_MAX_HDRS) {
            vstart = colon + 1;
            while (vstart < line_end && (*vstart == ' ' || *vstart == '\t')) {
                vstart++;
            }
            vlen = (size_t)(line_end - vstart);
            while (vlen > 0 && (vstart[vlen - 1] == ' ' || vstart[vlen - 1] == '\t')) {
                vlen--;
            }
            req->hdrs[req->hdr_count].name = p;
            req->hdrs[req->hdr_count].name_len = (size_t)(colon - p);
            req->hdrs[req->hdr_count].value = vstart;
            req->hdrs[req->hdr_count].value_len = vlen;

            if (req->hdrs[req->hdr_count].name_len == 14 &&
                ap_strncasecmp(p, "Content-Length", 14) == 0) {
                req->content_length = parse_decimal_len(vstart, vlen);
                if (req->content_length > AP_RTSP_MAX_REQ_BUF) {
                    return -1;
                }
            }
            req->hdr_count++;
        }

        if (line_end + 2 <= end && line_end[0] == '\r' && line_end[1] == '\n') {
            p = line_end + 2;
        } else {
            break;
        }
    }

    if (hdr_bytes + req->content_length > len) {
        return 0; /* Need more body bytes */
    }
    req->body = buf + hdr_bytes;
    req->total_len = hdr_bytes + req->content_length;
    return 1;
}

const char *ap_rtsp_get_hdr(const ap_rtsp_req_t *req, const char *name, size_t *out_len)
{
    size_t nlen = strlen(name);
    size_t i;
    for (i = 0; i < req->hdr_count; i++) {
        if (req->hdrs[i].name_len == nlen &&
            ap_strncasecmp(req->hdrs[i].name, name, nlen) == 0) {
            if (out_len) *out_len = req->hdrs[i].value_len;
            return req->hdrs[i].value;
        }
    }
    return NULL;
}

int ap_rtsp_build_resp(uint8_t *out, size_t cap,
                       int status, const char *reason,
                       const char *cseq,
                       const char *content_type,
                       const uint8_t *body, size_t body_len,
                       const char *extra_hdrs,
                       size_t *out_len)
{
    int n = 0;
    size_t pos = 0;

    n = snprintf((char *)out + pos, cap - pos,
                 "RTSP/1.0 %d %s\r\n"
                 "Server: AirTunes/" AP_DEFAULT_SRCVERS "\r\n",
                 status, reason ? reason : "OK");
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;

    if (cseq && cseq[0]) {
        n = snprintf((char *)out + pos, cap - pos, "CSeq: %s\r\n", cseq);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
    if (extra_hdrs && extra_hdrs[0]) {
        n = snprintf((char *)out + pos, cap - pos, "%s", extra_hdrs);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
    if (content_type && content_type[0]) {
        n = snprintf((char *)out + pos, cap - pos, "Content-Type: %s\r\n", content_type);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
    if (body_len > 0) {
        n = snprintf((char *)out + pos, cap - pos, "Content-Length: %zu\r\n", body_len);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
    n = snprintf((char *)out + pos, cap - pos, "\r\n");
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;

    if (body_len > 0) {
        if (body_len > cap - pos) return -1;
        memcpy(out + pos, body, body_len);
        pos += body_len;
    }
    *out_len = pos;
    return 0;
}
