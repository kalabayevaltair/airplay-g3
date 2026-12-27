/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Single-threaded poll() server: mDNS + RTSP/HTTP + Pairing + FairPlay + NTP + Mirror.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "airplay_g3.h"
#include "bplist.h"
#include "crypto.h"
#include "fairplay.h"
#include "mdns.h"
#include "mirror.h"
#include "rtsp.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct ap_server {
    airplay_config_t cfg;
    airplay_video_sink_t sink;
    ap_identity_t id;
    ap_mdns_t mdns;

    int rtsp_listen_fd;
    int rtsp_fd;
    uint16_t rtsp_port;

    int mirror_listen_fd;
    int mirror_fd;
    uint16_t mirror_port;

    int timing_fd;
    uint16_t timing_port;

    int audio_data_fd;
    int audio_ctrl_fd;
    uint16_t audio_data_port;
    uint16_t audio_ctrl_port;

    /* Per-session protocol state */
    ap_pairing_t pairing;
    ap_fairplay_t fairplay;
    uint8_t eaes_key[16];
    bool have_eaes_key;

    /* RTSP buffers */
    uint8_t rx_buf[AP_RTSP_MAX_REQ_BUF];
    size_t rx_len;
    uint8_t tx_buf[AP_RTSP_MAX_RESP_BUF];

    /* Scratch bplist docs (kept in server struct to keep stack tiny) */
    ap_bp_doc_t bp_req;
    ap_bp_doc_t bp_res;
    uint8_t bp_out[4096];

    /* Mirror video stream decoder (holds 2 MiB static frame buffer) */
    ap_mirror_t mirror;

    /* Lifecycle */
    volatile int stop_flag;
    bool session_had_mirror;
    bool session_done;
};

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int open_tcp_listener(uint16_t port, uint16_t *out_port)
{
    int fd, one = 1;
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 4) < 0) {
        close(fd);
        return -1;
    }
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) < 0) {
        close(fd);
        return -1;
    }
    set_nonblock(fd);
    *out_port = ntohs(addr.sin_port);
    return fd;
}

static int open_udp_socket(uint16_t port, uint16_t *out_port)
{
    int fd, one = 1;
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) < 0) {
        close(fd);
        return -1;
    }
    set_nonblock(fd);
    *out_port = ntohs(addr.sin_port);
    return fd;
}

static void close_fd(int *fd)
{
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static void reset_session_streams(ap_server_t *srv)
{
    close_fd(&srv->mirror_fd);
    close_fd(&srv->mirror_listen_fd);
    close_fd(&srv->audio_data_fd);
    close_fd(&srv->audio_ctrl_fd);
    close_fd(&srv->timing_fd);
    srv->mirror_port = 0;
    srv->audio_data_port = 0;
    srv->audio_ctrl_port = 0;
    srv->timing_port = 0;
    srv->have_eaes_key = false;
    ap_zero_mem(srv->eaes_key, sizeof(srv->eaes_key));
    ap_mirror_reset_session(&srv->mirror);
}

static void close_rtsp_client(ap_server_t *srv)
{
    bool had = srv->session_had_mirror;
    reset_session_streams(srv);
    close_fd(&srv->rtsp_fd);
    srv->rx_len = 0;
    ap_pairing_reset(&srv->pairing);
    ap_fairplay_clear(&srv->fairplay);
    if (had) {
        if (srv->sink.on_session_end) {
            srv->sink.on_session_end(srv->sink.ctx);
        }
        srv->session_had_mirror = false;
        srv->session_done = true;
    }
}

static int send_all(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0;
    int retries = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && retries < 200) {
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLOUT;
                pfd.revents = 0;
                (void)poll(&pfd, 1, 5);
                retries++;
                continue;
            }
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
        retries = 0;
    }
    return 0;
}

static int send_rtsp(ap_server_t *srv, int status, const char *reason,
                     const char *cseq, const char *ctype,
                     const uint8_t *body, size_t body_len,
                     const char *extra_hdrs)
{
    size_t out_len = 0;
    if (ap_rtsp_build_resp(srv->tx_buf, sizeof(srv->tx_buf),
                           status, reason, cseq, ctype,
                           body, body_len, extra_hdrs, &out_len) != 0) {
        return -1;
    }
    return send_all(srv->rtsp_fd, srv->tx_buf, out_len);
}

static void handle_info(ap_server_t *srv, const ap_rtsp_req_t *req, const char *cseq)
{
    ap_bp_doc_t *d = &srv->bp_res;
    ap_bp_dict_builder_t root;
    size_t ct_len = 0;
    const char *ct = ap_rtsp_get_hdr(req, "Content-Type", &ct_len);
    bool qualifier_only = false;
    bool want_ap_txt = false;
    bool want_raop_txt = false;
    size_t bp_len = 0;

    ap_bp_init(d);
    ap_bp_db_init(&root);

    if (ct && ct_len > 0 && req->content_length > 0 &&
        strstr(ct, "x-apple-binary-plist") != NULL) {
        if (ap_bp_parse(&srv->bp_req, req->body, req->content_length) == 0) {
            int qarr = ap_bp_dict_get(&srv->bp_req, srv->bp_req.root, "qualifier");
            int qn = ap_bp_array_len(&srv->bp_req, qarr);
            int i;
            for (i = 0; i < qn; i++) {
                const char *qs = NULL;
                size_t ql = 0;
                if (ap_bp_get_string(&srv->bp_req, ap_bp_array_get(&srv->bp_req, qarr, i), &qs, &ql) == 0) {
                    if (ql == 10 && memcmp(qs, "txtAirPlay", 10) == 0) want_ap_txt = true;
                    if (ql == 7 && memcmp(qs, "txtRAOP", 7) == 0) want_raop_txt = true;
                }
            }
            qualifier_only = true;
        }
    }

    if (want_ap_txt) {
        size_t tlen = 0;
        const uint8_t *t = ap_mdns_get_airplay_txt(&srv->mdns, &tlen);
        ap_bp_db_set(d, &root, "txtAirPlay", ap_bp_new_data(d, t, tlen));
    }
    if (want_raop_txt) {
        size_t tlen = 0;
        const uint8_t *t = ap_mdns_get_raop_txt(&srv->mdns, &tlen);
        ap_bp_db_set(d, &root, "txtRAOP", ap_bp_new_data(d, t, tlen));
    }

    if (!qualifier_only) {
        char mac_colon[18];
        ap_bp_dict_builder_t disp;
        int disp_item;
        int disp_arr;

        ap_format_mac_colon(srv->cfg.mac, mac_colon);

        ap_bp_db_set(d, &root, "deviceID", ap_bp_new_string(d, mac_colon));
        ap_bp_db_set(d, &root, "macAddress", ap_bp_new_string(d, mac_colon));
        ap_bp_db_set(d, &root, "pk", ap_bp_new_data(d, srv->id.ed_pk, 32));
        ap_bp_db_set(d, &root, "features", ap_bp_new_uint(d, AP_DEFAULT_FEATURES_U64));
        ap_bp_db_set(d, &root, "name", ap_bp_new_string(d, srv->mdns.name));
        ap_bp_db_set(d, &root, "pi", ap_bp_new_string(d, AP_DEFAULT_PI));
        ap_bp_db_set(d, &root, "vv", ap_bp_new_uint(d, 2));
        ap_bp_db_set(d, &root, "statusFlags", ap_bp_new_uint(d, 68));
        ap_bp_db_set(d, &root, "keepAliveLowPower", ap_bp_new_bool(d, true));
        ap_bp_db_set(d, &root, "keepAliveSendStatsAsBody", ap_bp_new_bool(d, true));
        ap_bp_db_set(d, &root, "sourceVersion", ap_bp_new_string(d, AP_DEFAULT_SRCVERS));
        ap_bp_db_set(d, &root, "model", ap_bp_new_string(d, AP_DEFAULT_MODEL));

        ap_bp_db_init(&disp);
        ap_bp_db_set(d, &disp, "uuid", ap_bp_new_string(d, "e0ff8a27-6738-3d56-8a16-cc53aacee925"));
        ap_bp_db_set(d, &disp, "widthPhysical", ap_bp_new_uint(d, 0));
        ap_bp_db_set(d, &disp, "heightPhysical", ap_bp_new_uint(d, 0));
        ap_bp_db_set(d, &disp, "width", ap_bp_new_uint(d, srv->cfg.width));
        ap_bp_db_set(d, &disp, "height", ap_bp_new_uint(d, srv->cfg.height));
        ap_bp_db_set(d, &disp, "widthPixels", ap_bp_new_uint(d, srv->cfg.width));
        ap_bp_db_set(d, &disp, "heightPixels", ap_bp_new_uint(d, srv->cfg.height));
        ap_bp_db_set(d, &disp, "rotation", ap_bp_new_bool(d, false));
        ap_bp_db_set(d, &disp, "refreshRate",
                     ap_bp_new_real(d, srv->cfg.fps ? (1.0 / (double)srv->cfg.fps) : (1.0 / 60.0)));
        ap_bp_db_set(d, &disp, "maxFPS", ap_bp_new_uint(d, srv->cfg.fps));
        ap_bp_db_set(d, &disp, "overscanned", ap_bp_new_bool(d, false));
        ap_bp_db_set(d, &disp, "features", ap_bp_new_uint(d, 14));
        disp_item = ap_bp_db_finish(d, &disp);
        disp_arr = ap_bp_new_array(d, &disp_item, 1);
        ap_bp_db_set(d, &root, "displays", disp_arr);
    }

    d->root = ap_bp_db_finish(d, &root);
    if (d->root < 0 || ap_bp_encode(d, srv->bp_out, sizeof(srv->bp_out), &bp_len) != 0) {
        send_rtsp(srv, 500, "Internal Server Error", cseq, NULL, NULL, 0, NULL);
        return;
    }
    send_rtsp(srv, 200, "OK", cseq, "application/x-apple-binary-plist", srv->bp_out, bp_len, NULL);
}

static void handle_setup(ap_server_t *srv, const ap_rtsp_req_t *req, const char *cseq)
{
    ap_bp_doc_t *in = &srv->bp_req;
    ap_bp_doc_t *out = &srv->bp_res;
    ap_bp_dict_builder_t rdb;
    int ekey_idx, streams_idx;
    size_t bp_len = 0;

    if (ap_bp_parse(in, req->body, req->content_length) != 0) {
        send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
        return;
    }

    ap_bp_init(out);
    ap_bp_db_init(&rdb);

    /* SETUP #1: session keys (ekey + eiv) and NTP timing port */
    ekey_idx = ap_bp_dict_get(in, in->root, "ekey");
    if (ekey_idx >= 0) {
        const uint8_t *ekey = NULL;
        size_t ekey_len = 0;
        uint8_t aeskey[16];

        if (ap_bp_get_data(in, ekey_idx, &ekey, &ekey_len) != 0 || ekey_len != 72) {
            send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
            return;
        }
        if (ap_fairplay_decrypt(&srv->fairplay, ekey, aeskey) != 0) {
            AP_ERR("rtsp", "fairplay_decrypt failed");
            send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
            return;
        }
        if (srv->pairing.verified) {
            ap_derive_eaes_key(aeskey, srv->pairing.ecdh_secret, srv->eaes_key);
        } else {
            memcpy(srv->eaes_key, aeskey, 16);
        }
        ap_zero_mem(aeskey, sizeof(aeskey));
        srv->have_eaes_key = true;

        if (srv->timing_fd < 0) {
            srv->timing_fd = open_udp_socket(srv->cfg.timing_port, &srv->timing_port);
            if (srv->timing_fd < 0) {
                send_rtsp(srv, 500, "Internal Server Error", cseq, NULL, NULL, 0, NULL);
                return;
            }
        }
        ap_bp_db_set(out, &rdb, "timingPort", ap_bp_new_uint(out, srv->timing_port));
        ap_bp_db_set(out, &rdb, "eventPort", ap_bp_new_uint(out, 0));
        AP_INFO("rtsp", "SETUP #1 OK (timingPort=%u)", (unsigned)srv->timing_port);
    }

    /* SETUP #2: streams array (type 110 = mirror video, type 96 = audio blackhole) */
    streams_idx = ap_bp_dict_get(in, in->root, "streams");
    if (streams_idx >= 0) {
        int n = ap_bp_array_len(in, streams_idx);
        int out_items[8];
        size_t out_count = 0;
        int i;

        for (i = 0; i < n && out_count < 8; i++) {
            int s = ap_bp_array_get(in, streams_idx, i);
            uint64_t type = 0;
            if (ap_bp_get_uint(in, ap_bp_dict_get(in, s, "type"), &type) != 0) {
                continue;
            }

            if (type == 110) {
                uint64_t conn_id = 0;
                uint8_t vkey[16], viv[16];
                ap_bp_dict_builder_t sd;

                if (!srv->have_eaes_key) {
                    send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
                    return;
                }
                (void)ap_bp_get_uint(in, ap_bp_dict_get(in, s, "streamConnectionID"), &conn_id);
                ap_derive_mirror_keys(srv->eaes_key, conn_id, vkey, viv);
                ap_mirror_reset_session(&srv->mirror);
                ap_mirror_set_keys(&srv->mirror, vkey, viv);
                ap_zero_mem(vkey, sizeof(vkey));
                ap_zero_mem(viv, sizeof(viv));

                close_fd(&srv->mirror_fd);
                close_fd(&srv->mirror_listen_fd);
                srv->mirror_listen_fd = open_tcp_listener(srv->cfg.mirror_port, &srv->mirror_port);
                if (srv->mirror_listen_fd < 0) {
                    send_rtsp(srv, 500, "Internal Server Error", cseq, NULL, NULL, 0, NULL);
                    return;
                }
                srv->session_had_mirror = true;

                ap_bp_db_init(&sd);
                ap_bp_db_set(out, &sd, "type", ap_bp_new_uint(out, 110));
                ap_bp_db_set(out, &sd, "dataPort", ap_bp_new_uint(out, srv->mirror_port));
                out_items[out_count++] = ap_bp_db_finish(out, &sd);
                AP_INFO("rtsp", "SETUP video mirror (dataPort=%u)", (unsigned)srv->mirror_port);
            } else if (type == 96) {
                /* MVP video-only: accept audio setup with UDP blackhole sockets */
                ap_bp_dict_builder_t sd;
                if (srv->audio_data_fd < 0) {
                    srv->audio_data_fd = open_udp_socket(0, &srv->audio_data_port);
                }
                if (srv->audio_ctrl_fd < 0) {
                    srv->audio_ctrl_fd = open_udp_socket(0, &srv->audio_ctrl_port);
                }
                ap_bp_db_init(&sd);
                ap_bp_db_set(out, &sd, "type", ap_bp_new_uint(out, 96));
                ap_bp_db_set(out, &sd, "dataPort", ap_bp_new_uint(out, srv->audio_data_port));
                ap_bp_db_set(out, &sd, "controlPort", ap_bp_new_uint(out, srv->audio_ctrl_port));
                out_items[out_count++] = ap_bp_db_finish(out, &sd);
                AP_INFO("rtsp", "SETUP audio blackhole (dataPort=%u ctrlPort=%u)",
                        (unsigned)srv->audio_data_port, (unsigned)srv->audio_ctrl_port);
            }
        }
        ap_bp_db_set(out, &rdb, "streams", ap_bp_new_array(out, out_items, out_count));
    }

    out->root = ap_bp_db_finish(out, &rdb);
    if (out->root < 0 || ap_bp_encode(out, srv->bp_out, sizeof(srv->bp_out), &bp_len) != 0) {
        send_rtsp(srv, 500, "Internal Server Error", cseq, NULL, NULL, 0, NULL);
        return;
    }
    send_rtsp(srv, 200, "OK", cseq, "application/x-apple-binary-plist", srv->bp_out, bp_len, NULL);
}

static void dispatch_rtsp_req(ap_server_t *srv, const ap_rtsp_req_t *req)
{
    char cseq[32] = {0};
    size_t cseq_len = 0;
    const char *cseq_hdr = ap_rtsp_get_hdr(req, "CSeq", &cseq_len);
    if (cseq_hdr && cseq_len < sizeof(cseq)) {
        memcpy(cseq, cseq_hdr, cseq_len);
        cseq[cseq_len] = '\0';
    }

    AP_DBG("rtsp", "%s %s (len=%zu)", req->method, req->uri, req->content_length);

    if (strcmp(req->method, "GET") == 0 && strncmp(req->uri, "/info", 5) == 0) {
        handle_info(srv, req, cseq);
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->uri, "/pair-setup") == 0) {
        uint8_t pk[32];
        ap_pairing_setup(&srv->pairing, pk);
        send_rtsp(srv, 200, "OK", cseq, "application/octet-stream", pk, sizeof(pk), NULL);
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->uri, "/pair-verify") == 0) {
        if (req->content_length == 68 && req->body[0] == 1) {
            uint8_t res[96];
            if (ap_pairing_verify_step1(&srv->pairing, req->body, res) == 0) {
                send_rtsp(srv, 200, "OK", cseq, "application/octet-stream", res, sizeof(res), NULL);
            } else {
                send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
            }
        } else if (req->content_length == 68 && req->body[0] == 0) {
            if (ap_pairing_verify_step2(&srv->pairing, req->body) == 0) {
                send_rtsp(srv, 200, "OK", cseq, "application/octet-stream", NULL, 0, NULL);
            } else {
                send_rtsp(srv, 401, "Unauthorized", cseq, NULL, NULL, 0, NULL);
            }
        } else {
            send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
        }
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->uri, "/fp-setup") == 0) {
        if (req->content_length == 16) {
            uint8_t res[142];
            if (ap_fairplay_setup(&srv->fairplay, req->body, res) == 0) {
                send_rtsp(srv, 200, "OK", cseq, "application/octet-stream", res, sizeof(res), NULL);
            } else {
                send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
            }
        } else if (req->content_length == 164) {
            uint8_t res[32];
            if (ap_fairplay_handshake(&srv->fairplay, req->body, res) == 0) {
                send_rtsp(srv, 200, "OK", cseq, "application/octet-stream", res, sizeof(res), NULL);
            } else {
                send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
            }
        } else {
            send_rtsp(srv, 400, "Bad Request", cseq, NULL, NULL, 0, NULL);
        }
    } else if (strcmp(req->method, "OPTIONS") == 0) {
        send_rtsp(srv, 200, "OK", cseq, NULL, NULL, 0,
                  "Public: ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, "
                  "OPTIONS, GET_PARAMETER, SET_PARAMETER, POST, GET\r\n");
    } else if (strcmp(req->method, "SETUP") == 0) {
        handle_setup(srv, req, cseq);
    } else if (strcmp(req->method, "RECORD") == 0) {
        send_rtsp(srv, 200, "OK", cseq, NULL, NULL, 0, "Audio-Latency: 0\r\n");
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->uri, "/feedback") == 0) {
        send_rtsp(srv, 200, "OK", cseq, NULL, NULL, 0, NULL);
    } else if (strcmp(req->method, "GET_PARAMETER") == 0 ||
               strcmp(req->method, "SET_PARAMETER") == 0 ||
               strcmp(req->method, "FLUSH") == 0 ||
               strcmp(req->method, "POST") == 0) {
        send_rtsp(srv, 200, "OK", cseq, NULL, NULL, 0, NULL);
    } else if (strcmp(req->method, "TEARDOWN") == 0) {
        send_rtsp(srv, 200, "OK", cseq, NULL, NULL, 0, NULL);
        close_rtsp_client(srv);
    } else {
        send_rtsp(srv, 404, "Not Found", cseq, NULL, NULL, 0, NULL);
    }
}

static void handle_rtsp_read(ap_server_t *srv)
{
    ssize_t n;
    while (srv->rtsp_fd >= 0) {
        if (srv->rx_len >= sizeof(srv->rx_buf)) {
            close_rtsp_client(srv);
            return;
        }
        n = recv(srv->rtsp_fd, srv->rx_buf + srv->rx_len,
                 sizeof(srv->rx_buf) - srv->rx_len, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_rtsp_client(srv);
            return;
        }
        if (n == 0) {
            close_rtsp_client(srv);
            return;
        }
        srv->rx_len += (size_t)n;

        while (srv->rtsp_fd >= 0 && srv->rx_len > 0) {
            ap_rtsp_req_t req;
            int rc = ap_rtsp_parse(srv->rx_buf, srv->rx_len, &req);
            if (rc == 0) break;
            if (rc < 0) {
                close_rtsp_client(srv);
                return;
            }
            {
                size_t consumed = req.total_len;
                dispatch_rtsp_req(srv, &req);
                if (srv->rtsp_fd >= 0) {
                    size_t rem = srv->rx_len - consumed;
                    if (rem > 0) {
                        memmove(srv->rx_buf, srv->rx_buf + consumed, rem);
                    }
                    srv->rx_len = rem;
                }
            }
        }
    }
}

static void handle_mirror_read(ap_server_t *srv)
{
    uint8_t buf[32768];
    ssize_t n;
    while (srv->mirror_fd >= 0) {
        n = recv(srv->mirror_fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            AP_ERR("mirror", "recv error: %s", strerror(errno));
            close_fd(&srv->mirror_fd);
            return;
        }
        if (n == 0) {
            AP_INFO("mirror", "client closed video stream (%llu frames, %llu IDR)",
                    (unsigned long long)srv->mirror.frames_out,
                    (unsigned long long)srv->mirror.idr_frames);
            close_fd(&srv->mirror_fd);
            return;
        }
        if (ap_mirror_feed(&srv->mirror, buf, (size_t)n) != 0) {
            AP_ERR("mirror", "fatal stream error, dropping video socket");
            close_fd(&srv->mirror_fd);
            return;
        }
        if (srv->cfg.max_frames > 0 && srv->mirror.frames_out >= srv->cfg.max_frames) {
            AP_INFO("mirror", "reached max_frames=%llu", (unsigned long long)srv->cfg.max_frames);
            srv->stop_flag = 1;
            return;
        }
    }
}

static void handle_timing_read(ap_server_t *srv)
{
    uint8_t pkt[64];
    uint8_t resp[32];
    struct sockaddr_in src;
    socklen_t slen = sizeof(src);
    ssize_t n;

    while ((n = recvfrom(srv->timing_fd, pkt, sizeof(pkt), 0,
                         (struct sockaddr *)&src, &slen)) > 0) {
        if (n == 32 && pkt[0] == 0x80 && pkt[1] == 0xd2) {
            uint64_t now = ap_ntp_now_q32_32();
            memset(resp, 0, sizeof(resp));
            resp[0] = 0x80;
            resp[1] = 0xd3;
            resp[2] = 0x00;
            resp[3] = 0x07;
            /* Copy originate timestamp (client's transmit time at bytes 24..31 -> 8..15) */
            memcpy(resp + 8, pkt + 24, 8);
            /* Receive and transmit timestamps */
            ap_write_be64(resp + 16, now);
            ap_write_be64(resp + 24, now);
            (void)sendto(srv->timing_fd, resp, sizeof(resp), 0,
                         (struct sockaddr *)&src, slen);
        }
        slen = sizeof(src);
    }
}

static void drain_udp_blackhole(int fd)
{
    uint8_t discard[2048];
    while (recv(fd, discard, sizeof(discard), 0) > 0) {
        /* Intentionally drop audio packets in video-only MVP */
    }
}

void ap_config_defaults(airplay_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->name = AP_DEFAULT_NAME;
    cfg->mac[0] = 0x02;
    cfg->mac[1] = 0x44;
    cfg->mac[2] = 0x4A;
    cfg->mac[3] = 0x49;
    cfg->mac[4] = 0x47;
    cfg->mac[5] = 0x33;
    cfg->ipv4_be = htonl(INADDR_LOOPBACK);
    cfg->rtsp_port = AP_DEFAULT_PORT;
    cfg->mirror_port = 0;
    cfg->timing_port = 0;
    cfg->width = AP_DEFAULT_WIDTH;
    cfg->height = AP_DEFAULT_HEIGHT;
    cfg->fps = AP_DEFAULT_FPS;
    cfg->enable_mdns = true;
    cfg->once = false;
    cfg->max_frames = 0;
    cfg->log_level = AP_LOG_INFO;
}

ap_server_t *ap_server_init(const airplay_config_t *cfg, const airplay_video_sink_t *sink)
{
    ap_server_t *srv;

    if (!cfg || !sink) return NULL;
    g_ap_log_level = cfg->log_level;

    srv = (ap_server_t *)calloc(1, sizeof(*srv));
    if (!srv) return NULL;

    srv->cfg = *cfg;
    if (!srv->cfg.name || !srv->cfg.name[0]) {
        srv->cfg.name = AP_DEFAULT_NAME;
    }
    srv->sink = *sink;
    srv->rtsp_listen_fd = -1;
    srv->rtsp_fd = -1;
    srv->mirror_listen_fd = -1;
    srv->mirror_fd = -1;
    srv->timing_fd = -1;
    srv->audio_data_fd = -1;
    srv->audio_ctrl_fd = -1;
    srv->mdns.sock = -1;

    ap_identity_from_mac(&srv->id, srv->cfg.mac);
    ap_pairing_init(&srv->pairing, &srv->id);
    ap_fairplay_init(&srv->fairplay);
    ap_mirror_init(&srv->mirror, &srv->sink, srv->cfg.width, srv->cfg.height, srv->cfg.fps);

    srv->rtsp_listen_fd = open_tcp_listener(srv->cfg.rtsp_port, &srv->rtsp_port);
    if (srv->rtsp_listen_fd < 0) {
        AP_ERR("srv", "failed to bind RTSP port %u: %s",
               (unsigned)srv->cfg.rtsp_port, strerror(errno));
        free(srv);
        return NULL;
    }

    ap_mdns_config(&srv->mdns, srv->cfg.name, srv->cfg.mac, srv->id.ed_pk,
                   srv->cfg.ipv4_be, srv->rtsp_port);
    if (srv->cfg.enable_mdns) {
        if (ap_mdns_open(&srv->mdns) == 0) {
            (void)ap_mdns_send_announce(&srv->mdns);
        }
    }

    AP_INFO("srv", "airplay-g3 '%s' listening on TCP :%u (video-only MVP)",
            srv->mdns.name, (unsigned)srv->rtsp_port);
    return srv;
}

int ap_server_run(ap_server_t *srv)
{
    if (!srv) return -1;

    while (!srv->stop_flag) {
        struct pollfd pfds[7];
        int idx[7];
        nfds_t nfds = 0;
        int rc;
        nfds_t i;

        if (srv->mdns.sock >= 0) {
            pfds[nfds].fd = srv->mdns.sock;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            idx[nfds++] = 0;
        }
        if (srv->rtsp_listen_fd >= 0) {
            pfds[nfds].fd = srv->rtsp_listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            idx[nfds++] = 1;
        }
        if (srv->rtsp_fd >= 0) {
            pfds[nfds].fd = srv->rtsp_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            idx[nfds++] = 2;
        }
        if (srv->mirror_listen_fd >= 0) {
            pfds[nfds].fd = srv->mirror_listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            idx[nfds++] = 3;
        }
        if (srv->mirror_fd >= 0) {
            pfds[nfds].fd = srv->mirror_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            idx[nfds++] = 4;
        }
        if (srv->timing_fd >= 0) {
            pfds[nfds].fd = srv->timing_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            idx[nfds++] = 5;
        }
        if (srv->audio_data_fd >= 0) {
            pfds[nfds].fd = srv->audio_data_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            idx[nfds++] = 6;
        }

        rc = poll(pfds, nfds, 100);
        if (rc < 0) {
            if (errno == EINTR) continue;
            AP_ERR("srv", "poll failed: %s", strerror(errno));
            return -1;
        }
        if (srv->audio_ctrl_fd >= 0) {
            drain_udp_blackhole(srv->audio_ctrl_fd);
        }

        for (i = 0; i < nfds; i++) {
            if (!(pfds[i].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            switch (idx[i]) {
            case 0:
                ap_mdns_poll_read(&srv->mdns);
                break;
            case 1: {
                int cfd = accept(srv->rtsp_listen_fd, NULL, NULL);
                if (cfd >= 0) {
                    int one = 1;
                    if (srv->rtsp_fd >= 0) close_rtsp_client(srv);
                    set_nonblock(cfd);
                    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    srv->rtsp_fd = cfd;
                    srv->rx_len = 0;
                    srv->session_had_mirror = false;
                }
                break;
            }
            case 2:
                handle_rtsp_read(srv);
                break;
            case 3: {
                int mfd = accept(srv->mirror_listen_fd, NULL, NULL);
                if (mfd >= 0) {
                    int one = 1;
                    close_fd(&srv->mirror_fd);
                    set_nonblock(mfd);
                    setsockopt(mfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    srv->mirror_fd = mfd;
                    AP_INFO("mirror", "video client connected");
                }
                break;
            }
            case 4:
                handle_mirror_read(srv);
                break;
            case 5:
                handle_timing_read(srv);
                break;
            case 6:
                drain_udp_blackhole(srv->audio_data_fd);
                break;
            }
        }

        if (srv->cfg.once && srv->session_done && srv->rtsp_fd < 0 && srv->mirror_fd < 0) {
            break;
        }
    }

    return 0;
}

void ap_server_stop(ap_server_t *srv)
{
    if (srv) srv->stop_flag = 1;
}

void ap_server_destroy(ap_server_t *srv)
{
    if (!srv) return;
    close_rtsp_client(srv);
    close_fd(&srv->rtsp_listen_fd);
    ap_mdns_close(&srv->mdns);
    ap_pairing_clear(&srv->pairing);
    ap_fairplay_clear(&srv->fairplay);
    ap_zero_mem(&srv->id, sizeof(srv->id));
    free(srv);
}

uint16_t ap_server_get_rtsp_port(const ap_server_t *srv)
{
    return srv ? srv->rtsp_port : 0;
}

uint16_t ap_server_get_mirror_port(const ap_server_t *srv)
{
    return srv ? srv->mirror_port : 0;
}

uint16_t ap_server_get_timing_port(const ap_server_t *srv)
{
    return srv ? srv->timing_port : 0;
}
