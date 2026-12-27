/*
 * airplay-g3 end-to-end mock AirPlay Screen Mirroring client.
 * Exercises: GET /info, POST /pair-setup, POST /pair-verify (1+2),
 * POST /fp-setup (1+2), OPTIONS, SETUP #1 (ekey/eiv/FairPlay), UDP NTP ping,
 * RECORD, SETUP #2 (type 110 video + type 96 audio blackhole),
 * streaming AVCDecoderConfigurationRecord + AES-128-CTR encrypted H.264 frames,
 * POST /feedback, and TEARDOWN.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "aes128_ctr.h"
#include "bplist.h"
#include "crypto.h"
#include "fairplay.h"
#include "util.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int tcp_connect_local(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    int one = 1;
    assert(fd >= 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect");
        close(fd);
        return -1;
    }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static int send_all(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_exact(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int rtsp_exchange(int fd, const char *method, const char *uri, int cseq,
                         const char *ctype, const uint8_t *body, size_t body_len,
                         int *out_status, uint8_t *resp_body, size_t resp_cap, size_t *resp_len)
{
    char hdr[1024];
    int hlen;
    uint8_t rbuf[16384];
    size_t rpos = 0;
    const char *hdr_end = NULL;
    size_t content_len = 0;

    if (body_len > 0 && ctype) {
        hlen = snprintf(hdr, sizeof(hdr),
                        "%s %s RTSP/1.0\r\nCSeq: %d\r\nContent-Type: %s\r\nContent-Length: %zu\r\n\r\n",
                        method, uri, cseq, ctype, body_len);
    } else {
        hlen = snprintf(hdr, sizeof(hdr),
                        "%s %s RTSP/1.0\r\nCSeq: %d\r\n\r\n",
                        method, uri, cseq);
    }
    assert(hlen > 0 && (size_t)hlen < sizeof(hdr));
    if (send_all(fd, (const uint8_t *)hdr, (size_t)hlen) != 0) return -1;
    if (body_len > 0 && send_all(fd, body, body_len) != 0) return -1;

    while (!hdr_end) {
        ssize_t n = recv(fd, rbuf + rpos, sizeof(rbuf) - rpos - 1, 0);
        if (n <= 0) return -1;
        rpos += (size_t)n;
        rbuf[rpos] = '\0';
        hdr_end = strstr((const char *)rbuf, "\r\n\r\n");
    }

    *out_status = 0;
    sscanf((const char *)rbuf, "RTSP/1.0 %d", out_status);
    {
        const char *cl = strstr((const char *)rbuf, "Content-Length:");
        if (!cl) cl = strstr((const char *)rbuf, "content-length:");
        if (cl && cl < hdr_end) {
            content_len = strtoul(cl + 15, NULL, 10);
        }
    }

    {
        size_t hdr_bytes = (size_t)(hdr_end - (const char *)rbuf) + 4;
        size_t have_body = rpos - hdr_bytes;
        assert(content_len <= resp_cap);
        if (have_body > 0) {
            size_t cp = (have_body < content_len) ? have_body : content_len;
            memcpy(resp_body, rbuf + hdr_bytes, cp);
            have_body = cp;
        }
        if (content_len > have_body) {
            if (recv_exact(fd, resp_body + have_body, content_len - have_body) != 0) return -1;
        }
        *resp_len = content_len;
    }
    return 0;
}

/* Simple Annex-B H.264 parser returning slice of raw file */
typedef struct {
    const uint8_t *ptr;
    size_t len;
    uint8_t type;
} nal_t;

static size_t split_annexb_nals(const uint8_t *buf, size_t len, nal_t *out, size_t cap)
{
    size_t count = 0;
    size_t i = 0;
    size_t nal_start = (size_t)-1;

    while (i + 3 < len) {
        size_t sc = 0;
        if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1) {
            sc = 3;
        } else if (i + 4 < len && buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 0 && buf[i + 3] == 1) {
            sc = 4;
        }
        if (sc > 0) {
            if (nal_start != (size_t)-1 && count < cap) {
                size_t nl = i - nal_start;
                if (nl > 0) {
                    out[count].ptr = buf + nal_start;
                    out[count].len = nl;
                    out[count].type = (uint8_t)(buf[nal_start] & 0x1Fu);
                    count++;
                }
            }
            i += sc;
            nal_start = i;
        } else {
            i++;
        }
    }
    if (nal_start != (size_t)-1 && nal_start < len && count < cap) {
        out[count].ptr = buf + nal_start;
        out[count].len = len - nal_start;
        out[count].type = (uint8_t)(buf[nal_start] & 0x1Fu);
        count++;
    }
    return count;
}

static uint8_t *read_file_all(const char *path, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    long sz;
    uint8_t *buf;
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) { fclose(fp); return NULL; }
    buf = (uint8_t *)malloc((size_t)sz);
    assert(buf != NULL);
    assert(fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
    fclose(fp);
    *out_len = (size_t)sz;
    return buf;
}

static void put_f32_le(uint8_t *p, float v)
{
    uint32_t bits;
    memcpy(&bits, &v, sizeof(bits));
    ap_write_le32(p, bits);
}

int main(int argc, char **argv)
{
    uint16_t rtsp_port = 17000;
    const char *input_h264 = "build/test_input.h264";
    int rtsp_fd, mirror_fd, status, cseq = 1;
    uint8_t resp[8192];
    size_t rlen = 0;

    uint8_t srv_ed_pk[32];
    uint8_t cli_seed[32], cli_ed_sk[64], cli_ed_pk[32];
    uint8_t cli_x_sk[32], cli_x_pk[32];
    uint8_t shared[32], aeskey[16], eaes_key[16];
    uint8_t fp_keymsg[164], ekey[72], eiv[16];
    uint64_t timing_port = 0, mirror_port = 0, audio_data_port = 0;
    uint64_t stream_conn_id = 0x8000000000123456ULL;
    uint8_t vkey[16], viv[16];
    ap_aes128_ctr_t v_enc;

    if (argc >= 2) rtsp_port = (uint16_t)atoi(argv[1]);
    if (argc >= 3) input_h264 = argv[2];

    printf("[e2e] connecting to 127.0.0.1:%u, input=%s\n", (unsigned)rtsp_port, input_h264);
    rtsp_fd = tcp_connect_local(rtsp_port);
    assert(rtsp_fd >= 0);

    /* 1. GET /info */
    assert(rtsp_exchange(rtsp_fd, "GET", "/info", cseq++, NULL, NULL, 0,
                         &status, resp, sizeof(resp), &rlen) == 0);
    assert(status == 200 && rlen > 40);
    {
        ap_bp_doc_t info;
        const char *name = NULL;
        size_t nlen = 0;
        assert(ap_bp_parse(&info, resp, rlen) == 0);
        assert(ap_bp_get_string(&info, ap_bp_dict_get(&info, info.root, "name"), &name, &nlen) == 0);
        assert(nlen == strlen("DJI Goggles 3") && memcmp(name, "DJI Goggles 3", nlen) == 0);
    }
    printf("[e2e] GET /info OK (name='DJI Goggles 3', bplist=%zuB)\n", rlen);

    /* 2. POST /pair-setup */
    assert(ap_random_bytes(cli_seed, 32) == 0);
    crypto_ed25519_key_pair(cli_ed_sk, cli_ed_pk, cli_seed);
    assert(rtsp_exchange(rtsp_fd, "POST", "/pair-setup", cseq++, "application/octet-stream",
                         cli_ed_pk, 32, &status, resp, sizeof(resp), &rlen) == 0);
    assert(status == 200 && rlen == 32);
    memcpy(srv_ed_pk, resp, 32);
    printf("[e2e] POST /pair-setup OK\n");

    /* 3. POST /pair-verify step 1 + step 2 */
    {
        uint8_t req1[68] = {0}, req2[68] = {0};
        uint8_t srv_x_pk[32], h_k[64], h_iv[64], pv_k[16], pv_iv[16];
        uint8_t sig_msg[64], srv_sig[64], cli_sig[64];
        ap_aes128_ctr_t pv_ctr;

        assert(ap_random_bytes(cli_x_sk, 32) == 0);
        crypto_x25519_public_key(cli_x_pk, cli_x_sk);

        req1[0] = 1;
        memcpy(req1 + 4, cli_x_pk, 32);
        memcpy(req1 + 36, cli_ed_pk, 32);
        assert(rtsp_exchange(rtsp_fd, "POST", "/pair-verify", cseq++, "application/octet-stream",
                             req1, 68, &status, resp, sizeof(resp), &rlen) == 0);
        assert(status == 200 && rlen == 96);

        memcpy(srv_x_pk, resp, 32);
        crypto_x25519(shared, cli_x_sk, srv_x_pk);
        ap_sha512_2((const uint8_t *)"Pair-Verify-AES-Key", 19, shared, 32, h_k);
        ap_sha512_2((const uint8_t *)"Pair-Verify-AES-IV", 18, shared, 32, h_iv);
        memcpy(pv_k, h_k, 16);
        memcpy(pv_iv, h_iv, 16);

        ap_aes128_ctr_init(&pv_ctr, pv_k, pv_iv);
        ap_aes128_ctr_crypt(&pv_ctr, resp + 32, srv_sig, 64);

        memcpy(sig_msg, srv_x_pk, 32);
        memcpy(sig_msg + 32, cli_x_pk, 32);
        assert(crypto_ed25519_check(srv_sig, srv_ed_pk, sig_msg, 64) == 0);

        memcpy(sig_msg, cli_x_pk, 32);
        memcpy(sig_msg + 32, srv_x_pk, 32);
        crypto_ed25519_sign(cli_sig, cli_ed_sk, sig_msg, 64);
        ap_aes128_ctr_crypt(&pv_ctr, cli_sig, req2 + 4, 64);
        assert(rtsp_exchange(rtsp_fd, "POST", "/pair-verify", cseq++, "application/octet-stream",
                             req2, 68, &status, resp, sizeof(resp), &rlen) == 0);
        assert(status == 200);
    }
    printf("[e2e] POST /pair-verify (1+2) OK\n");

    /* 4. POST /fp-setup step 1 + step 2 */
    {
        uint8_t fp1[16] = {0};
        memcpy(fp1, "FPLY", 4);
        fp1[4] = 0x03;
        fp1[14] = 0x03;
        assert(rtsp_exchange(rtsp_fd, "POST", "/fp-setup", cseq++, "application/octet-stream",
                             fp1, 16, &status, resp, sizeof(resp), &rlen) == 0);
        assert(status == 200 && rlen == 142);

        memset(fp_keymsg, 0x42, sizeof(fp_keymsg));
        memcpy(fp_keymsg, "FPLY", 4);
        fp_keymsg[4] = 0x03;
        fp_keymsg[12] = 0x01;
        assert(rtsp_exchange(rtsp_fd, "POST", "/fp-setup", cseq++, "application/octet-stream",
                             fp_keymsg, 164, &status, resp, sizeof(resp), &rlen) == 0);
        assert(status == 200 && rlen == 32);
        assert(memcmp(resp + 12, fp_keymsg + 144, 20) == 0);
    }
    printf("[e2e] POST /fp-setup (1+2) OK\n");

    /* Derive the exact aeskey the server will decrypt from ekey */
    {
        ap_fairplay_t cli_fp;
        uint8_t fp_res[32];
        memset(ekey, 0x77, sizeof(ekey));
        memset(eiv, 0x11, sizeof(eiv));
        ap_fairplay_init(&cli_fp);
        assert(ap_fairplay_handshake(&cli_fp, fp_keymsg, fp_res) == 0);
        assert(ap_fairplay_decrypt(&cli_fp, ekey, aeskey) == 0);
        ap_derive_eaes_key(aeskey, shared, eaes_key);
    }

    /* 5. OPTIONS */
    assert(rtsp_exchange(rtsp_fd, "OPTIONS", "*", cseq++, NULL, NULL, 0,
                         &status, resp, sizeof(resp), &rlen) == 0);
    assert(status == 200);

    /* 6. SETUP #1 (keys + timing port) */
    {
        ap_bp_doc_t doc, res;
        ap_bp_dict_builder_t db;
        uint8_t bp[512];
        size_t bplen = 0;

        ap_bp_init(&doc);
        ap_bp_db_init(&db);
        ap_bp_db_set(&doc, &db, "ekey", ap_bp_new_data(&doc, ekey, 72));
        ap_bp_db_set(&doc, &db, "eiv", ap_bp_new_data(&doc, eiv, 16));
        ap_bp_db_set(&doc, &db, "timingProtocol", ap_bp_new_string(&doc, "NTP"));
        doc.root = ap_bp_db_finish(&doc, &db);
        assert(ap_bp_encode(&doc, bp, sizeof(bp), &bplen) == 0);

        assert(rtsp_exchange(rtsp_fd, "SETUP", "rtsp://127.0.0.1/session", cseq++,
                             "application/x-apple-binary-plist", bp, bplen,
                             &status, resp, sizeof(resp), &rlen) == 0);
        assert(status == 200);
        assert(ap_bp_parse(&res, resp, rlen) == 0);
        assert(ap_bp_get_uint(&res, ap_bp_dict_get(&res, res.root, "timingPort"), &timing_port) == 0);
        assert(timing_port > 0);
    }
    printf("[e2e] SETUP #1 OK (timingPort=%llu)\n", (unsigned long long)timing_port);

    /* 7. UDP NTP timing ping/reply */
    {
        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in dst;
        struct timeval tv = { 2, 0 };
        uint8_t ping[32] = { 0x80, 0xd2, 0x00, 0x07 };
        uint8_t pong[64];
        ssize_t n;
        assert(ufd >= 0);
        setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ap_write_be64(ping + 24, 0x123456789ABCDEF0ULL);
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons((uint16_t)timing_port);
        assert(sendto(ufd, ping, 32, 0, (struct sockaddr *)&dst, sizeof(dst)) == 32);
        n = recv(ufd, pong, sizeof(pong), 0);
        assert(n == 32 && pong[0] == 0x80 && pong[1] == 0xd3);
        assert(ap_read_be64(pong + 8) == 0x123456789ABCDEF0ULL);
        close(ufd);
    }
    printf("[e2e] UDP NTP timing echo OK\n");

    /* 8. RECORD */
    assert(rtsp_exchange(rtsp_fd, "RECORD", "rtsp://127.0.0.1/session", cseq++, NULL, NULL, 0,
                         &status, resp, sizeof(resp), &rlen) == 0);
    assert(status == 200);

    /* 9. SETUP #2 (type 110 mirror video + type 96 audio blackhole) */
    {
        ap_bp_doc_t doc, res;
        ap_bp_dict_builder_t db, sv, sa;
        int items[2], streams_idx, i;
        uint8_t bp[512];
        size_t bplen = 0;

        ap_bp_init(&doc);
        ap_bp_db_init(&sv);
        ap_bp_db_set(&doc, &sv, "type", ap_bp_new_uint(&doc, 110));
        ap_bp_db_set(&doc, &sv, "streamConnectionID", ap_bp_new_uint(&doc, stream_conn_id));
        items[0] = ap_bp_db_finish(&doc, &sv);

        ap_bp_db_init(&sa);
        ap_bp_db_set(&doc, &sa, "type", ap_bp_new_uint(&doc, 96));
        ap_bp_db_set(&doc, &sa, "controlPort", ap_bp_new_uint(&doc, 6001));
        items[1] = ap_bp_db_finish(&doc, &sa);

        ap_bp_db_init(&db);
        ap_bp_db_set(&doc, &db, "streams", ap_bp_new_array(&doc, items, 2));
        doc.root = ap_bp_db_finish(&doc, &db);
        assert(ap_bp_encode(&doc, bp, sizeof(bp), &bplen) == 0);

        assert(rtsp_exchange(rtsp_fd, "SETUP", "rtsp://127.0.0.1/session", cseq++,
                             "application/x-apple-binary-plist", bp, bplen,
                             &status, resp, sizeof(resp), &rlen) == 0);
        assert(status == 200);
        assert(ap_bp_parse(&res, resp, rlen) == 0);
        streams_idx = ap_bp_dict_get(&res, res.root, "streams");
        assert(ap_bp_array_len(&res, streams_idx) == 2);
        for (i = 0; i < 2; i++) {
            int s = ap_bp_array_get(&res, streams_idx, i);
            uint64_t t = 0, dp = 0;
            assert(ap_bp_get_uint(&res, ap_bp_dict_get(&res, s, "type"), &t) == 0);
            assert(ap_bp_get_uint(&res, ap_bp_dict_get(&res, s, "dataPort"), &dp) == 0);
            if (t == 110) mirror_port = dp;
            if (t == 96) audio_data_port = dp;
        }
        assert(mirror_port > 0 && audio_data_port > 0);
    }
    printf("[e2e] SETUP #2 OK (mirrorPort=%llu, audioBlackhole=%llu)\n",
           (unsigned long long)mirror_port, (unsigned long long)audio_data_port);

    /* Send a dummy UDP packet to the audio blackhole port */
    {
        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in dst;
        uint8_t dummy[160] = { 0x80, 0x60 };
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons((uint16_t)audio_data_port);
        (void)sendto(ufd, dummy, sizeof(dummy), 0, (struct sockaddr *)&dst, sizeof(dst));
        close(ufd);
    }

    /* 10. Connect to mirror video port & stream real H.264 frames encrypted with AES-128-CTR */
    ap_derive_mirror_keys(eaes_key, stream_conn_id, vkey, viv);
    ap_aes128_ctr_init(&v_enc, vkey, viv);

    mirror_fd = tcp_connect_local((uint16_t)mirror_port);
    assert(mirror_fd >= 0);

    {
        size_t flen = 0;
        uint8_t *fbuf = read_file_all(input_h264, &flen);
        nal_t nals[1024];
        size_t nnals, i;
        const nal_t *sps = NULL, *pps = NULL;
        int sent_frames = 0;

        assert(fbuf != NULL);
        nnals = split_annexb_nals(fbuf, flen, nals, 1024);
        assert(nnals > 2);

        for (i = 0; i < nnals; i++) {
            if (nals[i].type == 7 && !sps) sps = &nals[i];
            if (nals[i].type == 8 && !pps) pps = &nals[i];
        }
        assert(sps && pps);

        /* Send type 1 AVCDecoderConfigurationRecord */
        {
            uint8_t avcc[512];
            uint8_t hdr[128] = {0};
            size_t ap = 0;
            avcc[ap++] = 0x01;
            avcc[ap++] = (sps->len > 1) ? sps->ptr[1] : 0x42;
            avcc[ap++] = (sps->len > 2) ? sps->ptr[2] : 0x00;
            avcc[ap++] = (sps->len > 3) ? sps->ptr[3] : 0x1E;
            avcc[ap++] = 0xFF;
            avcc[ap++] = 0xE1;
            ap_write_be16(avcc + ap, (uint16_t)sps->len); ap += 2;
            memcpy(avcc + ap, sps->ptr, sps->len); ap += sps->len;
            avcc[ap++] = 0x01;
            ap_write_be16(avcc + ap, (uint16_t)pps->len); ap += 2;
            memcpy(avcc + ap, pps->ptr, pps->len); ap += pps->len;

            ap_write_le32(hdr + 0, (uint32_t)ap);
            hdr[4] = 1;
            put_f32_le(hdr + 16, 640.0f);
            put_f32_le(hdr + 20, 360.0f);
            assert(send_all(mirror_fd, hdr, 128) == 0);
            assert(send_all(mirror_fd, avcc, ap) == 0);
        }

        /* Send each VCL NAL (IDR=5 or non-IDR=1) as encrypted type 0 packet */
        for (i = 0; i < nnals; i++) {
            uint8_t *pkt;
            uint8_t hdr[128] = {0};
            size_t plen;
            uint64_t ntp_ts;

            if (nals[i].type != 1 && nals[i].type != 5) {
                continue;
            }
            plen = 4 + nals[i].len;
            pkt = (uint8_t *)malloc(plen);
            assert(pkt != NULL);
            ap_write_be32(pkt, (uint32_t)nals[i].len);
            memcpy(pkt + 4, nals[i].ptr, nals[i].len);
            ap_aes128_ctr_crypt(&v_enc, pkt, pkt, plen);

            ntp_ts = ((uint64_t)sent_frames * 0xFFFFFFFFULL) / 30ULL;
            ap_write_le32(hdr + 0, (uint32_t)plen);
            hdr[4] = 0;
            hdr[5] = (nals[i].type == 5) ? 0x10 : 0x00;
            ap_write_le64(hdr + 8, ntp_ts);

            assert(send_all(mirror_fd, hdr, 128) == 0);
            assert(send_all(mirror_fd, pkt, plen) == 0);
            free(pkt);
            sent_frames++;
        }
        free(fbuf);
        printf("[e2e] streamed %d encrypted H.264 VCL frames\n", sent_frames);
        assert(sent_frames == 60);
    }

    /* 11. POST /feedback */
    assert(rtsp_exchange(rtsp_fd, "POST", "/feedback", cseq++, NULL, NULL, 0,
                         &status, resp, sizeof(resp), &rlen) == 0);
    assert(status == 200);

    /* Close mirror TCP cleanly, wait briefly so server drains final packets, then TEARDOWN */
    close(mirror_fd);
    usleep(100000);

    assert(rtsp_exchange(rtsp_fd, "TEARDOWN", "rtsp://127.0.0.1/session", cseq++, NULL, NULL, 0,
                         &status, resp, sizeof(resp), &rlen) == 0);
    assert(status == 200);
    close(rtsp_fd);
    printf("[e2e] TEARDOWN OK — full E2E session completed\n");
    return 0;
}
