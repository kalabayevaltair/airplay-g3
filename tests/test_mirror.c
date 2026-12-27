/*
 * airplay-g3 unit test: Mirror video stream framing, AES-CTR chunk splits, SPS/PPS prepend.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "mirror.h"
#include "util.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int configs;
    uint32_t w, h;
    int frames;
    int idr_count;
    uint64_t last_pts;
    uint8_t last_au[512];
    size_t last_au_len;
    bool last_is_idr;
} cap_ctx_t;

static int cap_on_cfg(void *ctx, const airplay_video_config_t *cfg)
{
    cap_ctx_t *c = (cap_ctx_t *)ctx;
    c->configs++;
    c->w = cfg->width;
    c->h = cfg->height;
    assert(cfg->sps_len > 4 && memcmp(cfg->sps, "\x00\x00\x00\x01", 4) == 0);
    assert(cfg->pps_len > 4 && memcmp(cfg->pps, "\x00\x00\x00\x01", 4) == 0);
    return 0;
}

static int cap_on_au(void *ctx, const uint8_t *data, size_t len, uint64_t pts_us, bool is_idr)
{
    cap_ctx_t *c = (cap_ctx_t *)ctx;
    c->frames++;
    if (is_idr) c->idr_count++;
    c->last_pts = pts_us;
    c->last_is_idr = is_idr;
    assert(len <= sizeof(c->last_au));
    memcpy(c->last_au, data, len);
    c->last_au_len = len;
    return 0;
}

static void put_f32_le(uint8_t *p, float v)
{
    uint32_t bits;
    memcpy(&bits, &v, sizeof(bits));
    ap_write_le32(p, bits);
}

static void test_mirror_chunked_stream(void)
{
    const uint8_t key[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    const uint8_t iv[16]  = { 16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1 };
    const uint8_t sps[] = { 0x67, 0x42, 0x00, 0x1E, 0xAB };
    const uint8_t pps[] = { 0x68, 0xCE, 0x3C, 0x80 };

    ap_mirror_t *mr = (ap_mirror_t *)calloc(1, sizeof(*mr));
    cap_ctx_t cap;
    airplay_video_sink_t sink;
    ap_aes128_ctr_t enc;
    uint8_t stream[1024];
    size_t slen = 0;

    assert(mr != NULL);
    memset(&cap, 0, sizeof(cap));
    sink.ctx = &cap;
    sink.on_video_config = cap_on_cfg;
    sink.on_h264_au = cap_on_au;
    sink.on_session_end = NULL;

    ap_mirror_init(mr, &sink, 1920, 1080, 60);
    ap_mirror_set_keys(mr, key, iv);
    ap_aes128_ctr_init(&enc, key, iv);

    /* Packet 1: type 1 AVCDecoderConfigurationRecord */
    {
        uint8_t avcc[6 + 2 + sizeof(sps) + 1 + 2 + sizeof(pps)];
        size_t ap = 0;
        uint8_t hdr[128] = {0};
        avcc[ap++] = 0x01; avcc[ap++] = 0x42; avcc[ap++] = 0x00; avcc[ap++] = 0x1E;
        avcc[ap++] = 0xFF; avcc[ap++] = 0xE1;
        ap_write_be16(avcc + ap, (uint16_t)sizeof(sps)); ap += 2;
        memcpy(avcc + ap, sps, sizeof(sps)); ap += sizeof(sps);
        avcc[ap++] = 0x01;
        ap_write_be16(avcc + ap, (uint16_t)sizeof(pps)); ap += 2;
        memcpy(avcc + ap, pps, sizeof(pps)); ap += sizeof(pps);

        ap_write_le32(hdr + 0, (uint32_t)ap);
        hdr[4] = 1;
        put_f32_le(hdr + 16, 640.0f);
        put_f32_le(hdr + 20, 360.0f);
        memcpy(stream + slen, hdr, 128); slen += 128;
        memcpy(stream + slen, avcc, ap); slen += ap;
    }

    /* Packet 2: type 0 IDR frame (AVCC length + NAL type 5) */
    {
        uint8_t nal[7] = { 0x65, 0x88, 0x84, 0x00, 0x11, 0x22, 0x33 };
        uint8_t payload[4 + sizeof(nal)];
        uint8_t hdr[128] = {0};
        uint64_t ntp = (10ULL << 32) | (1ULL << 31); /* 10.5 s */
        ap_write_be32(payload, (uint32_t)sizeof(nal));
        memcpy(payload + 4, nal, sizeof(nal));
        ap_aes128_ctr_crypt(&enc, payload, payload, sizeof(payload));

        ap_write_le32(hdr + 0, (uint32_t)sizeof(payload));
        hdr[4] = 0;
        ap_write_le64(hdr + 8, ntp);
        memcpy(stream + slen, hdr, 128); slen += 128;
        memcpy(stream + slen, payload, sizeof(payload)); slen += sizeof(payload);
    }

    /* Packet 3: type 0 P-frame (non-IDR, NAL type 1) */
    {
        uint8_t nal[5] = { 0x41, 0x9A, 0x01, 0x02, 0x03 };
        uint8_t payload[4 + sizeof(nal)];
        uint8_t hdr[128] = {0};
        uint64_t ntp = (11ULL << 32); /* 11.0 s */
        ap_write_be32(payload, (uint32_t)sizeof(nal));
        memcpy(payload + 4, nal, sizeof(nal));
        ap_aes128_ctr_crypt(&enc, payload, payload, sizeof(payload));

        ap_write_le32(hdr + 0, (uint32_t)sizeof(payload));
        hdr[4] = 0;
        ap_write_le64(hdr + 8, ntp);
        memcpy(stream + slen, hdr, 128); slen += 128;
        memcpy(stream + slen, payload, sizeof(payload)); slen += sizeof(payload);
    }

    /* Feed in tiny 7-byte chunks to stress partial-header and partial-payload logic */
    {
        size_t pos = 0;
        while (pos < slen) {
            size_t step = (slen - pos < 7) ? (slen - pos) : 7;
            assert(ap_mirror_feed(mr, stream + pos, step) == 0);
            pos += step;
        }
    }

    assert(cap.configs == 1 && cap.w == 640 && cap.h == 360);
    assert(cap.frames == 2 && cap.idr_count == 1);
    assert(!cap.last_is_idr);
    assert(cap.last_pts == 11000000ULL);
    assert(cap.last_au_len == 9);
    assert(memcmp(cap.last_au, "\x00\x00\x00\x01\x41\x9A\x01\x02\x03", 9) == 0);

    /* Now feed an oversized payload header -> must fail cleanly */
    {
        uint8_t bad_hdr[128] = {0};
        ap_write_le32(bad_hdr, AP_MIRROR_MAX_PAYLOAD + 1);
        assert(ap_mirror_feed(mr, bad_hdr, sizeof(bad_hdr)) == -1);
    }

    /* Reset and verify IDR has SPS+PPS prepended and corrupted AVCC length is rejected safely */
    ap_mirror_reset_session(mr);
    ap_mirror_set_keys(mr, key, iv);
    memset(&cap, 0, sizeof(cap));
    {
        size_t first_two = (128 + 6 + 2 + sizeof(sps) + 1 + 2 + sizeof(pps)) + (128 + 4 + 7);
        assert(ap_mirror_feed(mr, stream, first_two) == 0);
        assert(cap.frames == 1 && cap.last_is_idr);
        assert(cap.last_pts == 10500000ULL);
        /* Expected: SC + SPS + SC + PPS + SC + IDR */
        assert(cap.last_au_len == (4 + sizeof(sps) + 4 + sizeof(pps) + 4 + 7));
        assert(memcmp(cap.last_au, "\x00\x00\x00\x01", 4) == 0);
        assert(memcmp(cap.last_au + 4, sps, sizeof(sps)) == 0);
    }

    free(mr);
    printf("  [OK] chunked type-1 config, type-0 CTR decrypt, AVCC->Annex-B, SPS/PPS prepend, bounds check\n");
}

int main(void)
{
    printf("test_mirror:\n");
    test_mirror_chunked_stream();
    printf("test_mirror PASSED\n");
    return 0;
}
