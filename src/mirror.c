/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Mirror video stream state machine (static 2 MiB frame buffer, zero per-frame malloc).
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "mirror.h"
#include "util.h"

#include <string.h>

static const uint8_t ANNEXB_SC[4] = { 0x00, 0x00, 0x00, 0x01 };

void ap_mirror_init(ap_mirror_t *mr, const airplay_video_sink_t *sink,
                    uint32_t width, uint32_t height, uint32_t fps)
{
    /* Do not memset entire 2 MiB frame_buf repeatedly — initialize metadata only */
    mr->aes_ready = false;
    ap_aes128_ctr_clear(&mr->aes_ctr);
    mr->state = AP_MIRROR_STATE_HDR;
    mr->hdr_pos = 0;
    mr->payload_size = 0;
    mr->payload_type = 0;
    mr->pts_us = 0;
    mr->payload_pos = 0;
    mr->width = width;
    mr->height = height;
    mr->fps = fps;
    mr->sps_len = 0;
    mr->pps_len = 0;
    mr->sps_pps_len = 0;
    mr->pending_sps_pps = false;
    mr->frames_out = 0;
    mr->idr_frames = 0;
    mr->bad_packets = 0;
    mr->sink = sink;
}

void ap_mirror_reset_session(ap_mirror_t *mr)
{
    ap_mirror_init(mr, mr->sink, mr->width, mr->height, mr->fps);
}

void ap_mirror_set_keys(ap_mirror_t *mr, const uint8_t key[16], const uint8_t iv[16])
{
    ap_aes128_ctr_init(&mr->aes_ctr, key, iv);
    mr->aes_ready = true;
}

static int handle_codec_config(ap_mirror_t *mr, const uint8_t *payload, size_t len)
{
    float w_f = ap_read_le_f32(mr->hdr + 16);
    float h_f = ap_read_le_f32(mr->hdr + 20);
    uint16_t sps_sz, pps_sz;
    const uint8_t *sps_ptr, *pps_ptr;

    if (w_f >= 1.0f && w_f <= 8192.0f) mr->width = (uint32_t)w_f;
    if (h_f >= 1.0f && h_f <= 8192.0f) mr->height = (uint32_t)h_f;

    if (len < 11) {
        AP_ERR("mirror", "codec config too short (%zu)", len);
        mr->bad_packets++;
        return 0;
    }

    sps_sz = ap_read_be16(payload + 6);
    if (sps_sz == 0 || (size_t)sps_sz + 11 > len) {
        AP_ERR("mirror", "invalid SPS size %u (len=%zu)", (unsigned)sps_sz, len);
        mr->bad_packets++;
        return 0;
    }
    sps_ptr = payload + 8;

    pps_sz = ap_read_be16(payload + 8 + sps_sz + 1);
    if (pps_sz == 0 || (size_t)sps_sz + 11 + pps_sz > len) {
        AP_ERR("mirror", "invalid PPS size %u (len=%zu)", (unsigned)pps_sz, len);
        mr->bad_packets++;
        return 0;
    }
    pps_ptr = payload + 11 + sps_sz;

    if ((size_t)sps_sz + 4 > sizeof(mr->sps_buf) ||
        (size_t)pps_sz + 4 > sizeof(mr->pps_buf) ||
        (size_t)sps_sz + (size_t)pps_sz + 8 > sizeof(mr->sps_pps_buf)) {
        AP_ERR("mirror", "SPS+PPS exceeds headroom (%u + %u)", (unsigned)sps_sz, (unsigned)pps_sz);
        mr->bad_packets++;
        return 0;
    }

    memcpy(mr->sps_buf, ANNEXB_SC, 4);
    memcpy(mr->sps_buf + 4, sps_ptr, sps_sz);
    mr->sps_len = 4 + (size_t)sps_sz;

    memcpy(mr->pps_buf, ANNEXB_SC, 4);
    memcpy(mr->pps_buf + 4, pps_ptr, pps_sz);
    mr->pps_len = 4 + (size_t)pps_sz;

    memcpy(mr->sps_pps_buf, mr->sps_buf, mr->sps_len);
    memcpy(mr->sps_pps_buf + mr->sps_len, mr->pps_buf, mr->pps_len);
    mr->sps_pps_len = mr->sps_len + mr->pps_len;
    mr->pending_sps_pps = true;

    AP_INFO("mirror", "H.264 config %ux%u (SPS=%uB PPS=%uB)",
            mr->width, mr->height, (unsigned)sps_sz, (unsigned)pps_sz);

    if (mr->sink && mr->sink->on_video_config) {
        airplay_video_config_t cfg;
        cfg.width = mr->width;
        cfg.height = mr->height;
        cfg.fps = mr->fps;
        cfg.sps = mr->sps_buf;
        cfg.sps_len = mr->sps_len;
        cfg.pps = mr->pps_buf;
        cfg.pps_len = mr->pps_len;
        return mr->sink->on_video_config(mr->sink->ctx, &cfg);
    }
    return 0;
}

static int handle_video_payload(ap_mirror_t *mr, uint8_t *payload, size_t len)
{
    size_t off = 0;
    bool is_idr = false;
    uint8_t *out_ptr;
    size_t out_len;

    if (!mr->aes_ready) {
        AP_ERR("mirror", "video packet arrived before AES keys initialized");
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    /* Decrypt in-place using continuous AES-128-CTR keystream */
    ap_aes128_ctr_crypt(&mr->aes_ctr, payload, payload, len);

    /* Validate AVCC 4-byte BE lengths and rewrite to Annex-B start code in-place */
    while (off < len) {
        uint32_t nal_len;
        uint8_t nal_hdr;
        uint8_t nal_type;

        if (len - off < 5) {
            AP_DBG("mirror", "truncated AVCC NAL header at off=%zu len=%zu", off, len);
            mr->bad_packets++;
            return 0;
        }
        nal_len = ap_read_be32(payload + off);
        if (nal_len == 0 || nal_len > len - off - 4) {
            AP_DBG("mirror", "bad AVCC NAL length %u at off=%zu len=%zu",
                   nal_len, off, len);
            mr->bad_packets++;
            return 0;
        }
        nal_hdr = payload[off + 4];
        if ((nal_hdr & 0x80u) != 0) {
            AP_DBG("mirror", "forbidden_zero_bit set in NAL header 0x%02x", nal_hdr);
            mr->bad_packets++;
            return 0;
        }
        nal_type = (uint8_t)(nal_hdr & 0x1Fu);
        if (nal_type == 5) {
            is_idr = true;
        }
        memcpy(payload + off, ANNEXB_SC, 4);
        off += 4 + (size_t)nal_len;
    }

    if (off != len) {
        mr->bad_packets++;
        return 0;
    }

    /* Prepend cached SPS+PPS in headroom for IDR or first frame after config */
    if ((is_idr || mr->pending_sps_pps) && mr->sps_pps_len > 0) {
        out_ptr = payload - mr->sps_pps_len;
        memcpy(out_ptr, mr->sps_pps_buf, mr->sps_pps_len);
        out_len = mr->sps_pps_len + len;
        mr->pending_sps_pps = false;
    } else {
        out_ptr = payload;
        out_len = len;
    }

    mr->frames_out++;
    if (is_idr) mr->idr_frames++;

    if (mr->sink && mr->sink->on_h264_au) {
        return mr->sink->on_h264_au(mr->sink->ctx, out_ptr, out_len, mr->pts_us, is_idr);
    }
    return 0;
}

int ap_mirror_feed(ap_mirror_t *mr, const uint8_t *data, size_t len)
{
    size_t pos = 0;

    while (pos < len) {
        if (mr->state == AP_MIRROR_STATE_HDR) {
            size_t need = AP_MIRROR_HDR_LEN - mr->hdr_pos;
            size_t take = (len - pos < need) ? (len - pos) : need;
            memcpy(mr->hdr + mr->hdr_pos, data + pos, take);
            mr->hdr_pos += take;
            pos += take;

            if (mr->hdr_pos == AP_MIRROR_HDR_LEN) {
                uint64_t ntp_raw;
                mr->payload_size = ap_read_le32(mr->hdr + 0);
                mr->payload_type = mr->hdr[4];
                ntp_raw = ap_read_le64(mr->hdr + 8);
                mr->pts_us = ap_ntp_q32_32_to_us(ntp_raw);
                mr->hdr_pos = 0;
                mr->payload_pos = 0;

                if (mr->payload_size > AP_MIRROR_MAX_PAYLOAD) {
                    AP_ERR("mirror", "payload_size %u exceeds max %u",
                           mr->payload_size, (unsigned)AP_MIRROR_MAX_PAYLOAD);
                    mr->bad_packets++;
                    return -1;
                }
                if (mr->payload_size == 0) {
                    /* Type 2 heartbeat or empty packet */
                    mr->state = AP_MIRROR_STATE_HDR;
                } else {
                    mr->state = AP_MIRROR_STATE_PAYLOAD;
                }
            }
        } else {
            size_t need = (size_t)mr->payload_size - mr->payload_pos;
            size_t take = (len - pos < need) ? (len - pos) : need;
            uint8_t *dst = mr->frame_buf + AP_MIRROR_HEADROOM;

            /* Only copy payload types we process; skip report/heartbeat payload bytes */
            if (mr->payload_type == 0 || mr->payload_type == 1) {
                memcpy(dst + mr->payload_pos, data + pos, take);
            }
            mr->payload_pos += take;
            pos += take;

            if (mr->payload_pos == (size_t)mr->payload_size) {
                int rc = 0;
                if (mr->payload_type == 1) {
                    rc = handle_codec_config(mr, dst, (size_t)mr->payload_size);
                } else if (mr->payload_type == 0) {
                    rc = handle_video_payload(mr, dst, (size_t)mr->payload_size);
                }
                mr->state = AP_MIRROR_STATE_HDR;
                mr->payload_pos = 0;
                if (rc != 0) {
                    return rc;
                }
            }
        }
    }
    return 0;
}
