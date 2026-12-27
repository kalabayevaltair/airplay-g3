/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Zero-dependency mDNS / DNS-SD responder (UDP 5353, 224.0.0.251).
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "mdns.h"
#include "util.h"
#include "airplay_g3.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MDNS_GROUP_IP "224.0.0.251"

#define DNS_TYPE_A   1
#define DNS_TYPE_PTR 12
#define DNS_TYPE_TXT 16
#define DNS_TYPE_SRV 33
#define DNS_TYPE_ANY 255

#define DNS_CLASS_IN          1
#define DNS_CLASS_CACHE_FLUSH 0x8001

#define MDNS_TTL_PTR  4500
#define MDNS_TTL_HOST 120

static int txt_add_kv(uint8_t *buf, size_t cap, size_t *pos, const char *kv)
{
    size_t len = strlen(kv);
    if (len > 255 || len + 1 > cap - *pos) {
        return -1;
    }
    buf[(*pos)++] = (uint8_t)len;
    memcpy(buf + *pos, kv, len);
    *pos += len;
    return 0;
}

static void make_hostname(const char *name, char out[64])
{
    size_t i = 0, j = 0;
    int last_dash = 1;
    while (name[i] && j + 7 < 64) {
        unsigned char c = (unsigned char)name[i++];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            out[j++] = (char)c;
            last_dash = 0;
        } else if (!last_dash) {
            out[j++] = '-';
            last_dash = 1;
        }
    }
    while (j > 0 && out[j - 1] == '-') j--;
    if (j == 0) {
        memcpy(out, "dji-goggles-3", 13);
        j = 13;
    }
    memcpy(out + j, ".local", 6);
    out[j + 6] = '\0';
}

int ap_mdns_config(ap_mdns_t *m,
                   const char *name,
                   const uint8_t mac[6],
                   const uint8_t ed_pk[32],
                   uint32_t ipv4_be,
                   uint16_t port)
{
    char mac_colon[18];
    char kv[192];
    size_t p;

    memset(m, 0, sizeof(*m));
    m->sock = -1;

    snprintf(m->name, sizeof(m->name), "%s", (name && name[0]) ? name : AP_DEFAULT_NAME);
    make_hostname(m->name, m->hostname);
    memcpy(m->mac, mac, 6);
    ap_hex_encode(ed_pk, 32, m->pk_hex, 0);
    m->ipv4_be = ipv4_be;
    m->port = port;

    ap_format_mac_colon(m->mac, mac_colon);

    /* _airplay._tcp TXT */
    p = 0;
    snprintf(kv, sizeof(kv), "deviceid=%s", mac_colon);
    if (txt_add_kv(m->airplay_txt, sizeof(m->airplay_txt), &p, kv) != 0) return -1;
    if (txt_add_kv(m->airplay_txt, sizeof(m->airplay_txt), &p, "features=" AP_DEFAULT_FEATURES_STR) != 0) return -1;
    if (txt_add_kv(m->airplay_txt, sizeof(m->airplay_txt), &p, "flags=0x4") != 0) return -1;
    if (txt_add_kv(m->airplay_txt, sizeof(m->airplay_txt), &p, "model=" AP_DEFAULT_MODEL) != 0) return -1;
    if (txt_add_kv(m->airplay_txt, sizeof(m->airplay_txt), &p, "pi=" AP_DEFAULT_PI) != 0) return -1;
    snprintf(kv, sizeof(kv), "pk=%s", m->pk_hex);
    if (txt_add_kv(m->airplay_txt, sizeof(m->airplay_txt), &p, kv) != 0) return -1;
    if (txt_add_kv(m->airplay_txt, sizeof(m->airplay_txt), &p, "srcvers=" AP_DEFAULT_SRCVERS) != 0) return -1;
    if (txt_add_kv(m->airplay_txt, sizeof(m->airplay_txt), &p, "vv=2") != 0) return -1;
    m->airplay_txt_len = p;

    /* _raop._tcp TXT */
    p = 0;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "ch=2") != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "cn=0,1,2,3") != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "da=true") != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "et=0,3,5") != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "ft=" AP_DEFAULT_FEATURES_STR) != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "md=0,1,2") != 0) return -1;
    snprintf(kv, sizeof(kv), "pk=%s", m->pk_hex);
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, kv) != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "sf=0x4") != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "tp=UDP") != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "vn=65537") != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "vs=" AP_DEFAULT_SRCVERS) != 0) return -1;
    if (txt_add_kv(m->raop_txt, sizeof(m->raop_txt), &p, "vv=2") != 0) return -1;
    m->raop_txt_len = p;

    return 0;
}

const uint8_t *ap_mdns_get_airplay_txt(const ap_mdns_t *m, size_t *len)
{
    if (len) *len = m->airplay_txt_len;
    return m->airplay_txt;
}

const uint8_t *ap_mdns_get_raop_txt(const ap_mdns_t *m, size_t *len)
{
    if (len) *len = m->raop_txt_len;
    return m->raop_txt;
}

/* DNS wire encoding helpers */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    uint16_t ancount;
} pkt_w_t;

static int pw_labels(pkt_w_t *w, const char *const *labels, size_t nlabels)
{
    size_t i;
    for (i = 0; i < nlabels; i++) {
        size_t l = strlen(labels[i]);
        if (l == 0 || l > 63 || l + 1 > w->cap - w->pos) return -1;
        w->buf[w->pos++] = (uint8_t)l;
        memcpy(w->buf + w->pos, labels[i], l);
        w->pos += l;
    }
    if (w->pos >= w->cap) return -1;
    w->buf[w->pos++] = 0;
    return 0;
}

static int pw_dotted(pkt_w_t *w, const char *name)
{
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0) {
            if (dot) { p = dot + 1; continue; }
            break;
        }
        if (l > 63 || l + 1 > w->cap - w->pos) return -1;
        w->buf[w->pos++] = (uint8_t)l;
        memcpy(w->buf + w->pos, p, l);
        w->pos += l;
        if (!dot) break;
        p = dot + 1;
    }
    if (w->pos >= w->cap) return -1;
    w->buf[w->pos++] = 0;
    return 0;
}

static int pw_rr_hdr(pkt_w_t *w, uint16_t type, uint16_t cls, uint32_t ttl, size_t *rdlen_pos)
{
    if (10 > w->cap - w->pos) return -1;
    ap_write_be16(w->buf + w->pos, type);
    ap_write_be16(w->buf + w->pos + 2, cls);
    ap_write_be32(w->buf + w->pos + 4, ttl);
    *rdlen_pos = w->pos + 8;
    ap_write_be16(w->buf + w->pos + 8, 0);
    w->pos += 10;
    return 0;
}

static void pw_rr_finish(pkt_w_t *w, size_t rdlen_pos)
{
    uint16_t rdlen = (uint16_t)(w->pos - (rdlen_pos + 2));
    ap_write_be16(w->buf + rdlen_pos, rdlen);
    w->ancount++;
}

static void format_raop_inst(const ap_mdns_t *m, char out[96])
{
    char mac_compact[13];
    ap_format_mac_compact(m->mac, mac_compact);
    snprintf(out, 96, "%s@%s", mac_compact, m->name);
}

static int add_ptr_rr(pkt_w_t *w, const char *owner, const char *const *target, size_t tn, uint32_t ttl)
{
    size_t rp;
    if (pw_dotted(w, owner) != 0) return -1;
    if (pw_rr_hdr(w, DNS_TYPE_PTR, DNS_CLASS_IN, ttl, &rp) != 0) return -1;
    if (pw_labels(w, target, tn) != 0) return -1;
    pw_rr_finish(w, rp);
    return 0;
}

static int add_srv_rr(pkt_w_t *w, const char *const *owner, size_t on,
                      const char *host, uint16_t port, uint32_t ttl)
{
    size_t rp;
    if (pw_labels(w, owner, on) != 0) return -1;
    if (pw_rr_hdr(w, DNS_TYPE_SRV, DNS_CLASS_CACHE_FLUSH, ttl, &rp) != 0) return -1;
    if (6 > w->cap - w->pos) return -1;
    ap_write_be16(w->buf + w->pos, 0);    /* priority */
    ap_write_be16(w->buf + w->pos + 2, 0); /* weight */
    ap_write_be16(w->buf + w->pos + 4, port);
    w->pos += 6;
    if (pw_dotted(w, host) != 0) return -1;
    pw_rr_finish(w, rp);
    return 0;
}

static int add_txt_rr(pkt_w_t *w, const char *const *owner, size_t on,
                      const uint8_t *txt, size_t txt_len, uint32_t ttl)
{
    size_t rp;
    if (pw_labels(w, owner, on) != 0) return -1;
    if (pw_rr_hdr(w, DNS_TYPE_TXT, DNS_CLASS_CACHE_FLUSH, ttl, &rp) != 0) return -1;
    if (txt_len > w->cap - w->pos) return -1;
    memcpy(w->buf + w->pos, txt, txt_len);
    w->pos += txt_len;
    pw_rr_finish(w, rp);
    return 0;
}

static int add_a_rr(pkt_w_t *w, const char *host, uint32_t ipv4_be, uint32_t ttl)
{
    size_t rp;
    if (pw_dotted(w, host) != 0) return -1;
    if (pw_rr_hdr(w, DNS_TYPE_A, DNS_CLASS_CACHE_FLUSH, ttl, &rp) != 0) return -1;
    if (4 > w->cap - w->pos) return -1;
    memcpy(w->buf + w->pos, &ipv4_be, 4);
    w->pos += 4;
    pw_rr_finish(w, rp);
    return 0;
}

static void init_resp_hdr(pkt_w_t *w, uint8_t *out, size_t cap)
{
    w->buf = out;
    w->cap = cap;
    w->pos = 12;
    w->ancount = 0;
    memset(out, 0, 12);
    out[2] = 0x84; /* QR=1, AA=1 */
    out[3] = 0x00;
}

static void finalize_resp_hdr(pkt_w_t *w, size_t *out_len)
{
    ap_write_be16(w->buf + 6, w->ancount);
    *out_len = w->pos;
}

static int build_full_packet(const ap_mdns_t *m, uint8_t *out, size_t cap,
                             size_t *out_len, uint32_t ttl_ptr, uint32_t ttl_host)
{
    pkt_w_t w;
    char raop_inst[96];
    const char *ap_svc[] = { "_airplay", "_tcp", "local" };
    const char *raop_svc[] = { "_raop", "_tcp", "local" };
    const char *ap_full[4];
    const char *raop_full[4];

    if (cap < 12) return -1;
    format_raop_inst(m, raop_inst);
    ap_full[0] = m->name;      ap_full[1] = "_airplay"; ap_full[2] = "_tcp"; ap_full[3] = "local";
    raop_full[0] = raop_inst;  raop_full[1] = "_raop";  raop_full[2] = "_tcp"; raop_full[3] = "local";

    init_resp_hdr(&w, out, cap);

    if (add_ptr_rr(&w, "_services._dns-sd._udp.local", ap_svc, 3, ttl_ptr) != 0) return -1;
    if (add_ptr_rr(&w, "_services._dns-sd._udp.local", raop_svc, 3, ttl_ptr) != 0) return -1;
    if (add_ptr_rr(&w, "_airplay._tcp.local", ap_full, 4, ttl_ptr) != 0) return -1;
    if (add_ptr_rr(&w, "_raop._tcp.local", raop_full, 4, ttl_ptr) != 0) return -1;

    if (add_srv_rr(&w, ap_full, 4, m->hostname, m->port, ttl_host) != 0) return -1;
    if (add_txt_rr(&w, ap_full, 4, m->airplay_txt, m->airplay_txt_len, ttl_ptr) != 0) return -1;
    if (add_srv_rr(&w, raop_full, 4, m->hostname, m->port, ttl_host) != 0) return -1;
    if (add_txt_rr(&w, raop_full, 4, m->raop_txt, m->raop_txt_len, ttl_ptr) != 0) return -1;
    if (add_a_rr(&w, m->hostname, m->ipv4_be, ttl_host) != 0) return -1;

    finalize_resp_hdr(&w, out_len);
    return 0;
}

int ap_mdns_build_announce(const ap_mdns_t *m, uint8_t *out, size_t cap, size_t *out_len)
{
    return build_full_packet(m, out, cap, out_len, MDNS_TTL_PTR, MDNS_TTL_HOST);
}

int ap_mdns_build_goodbye(const ap_mdns_t *m, uint8_t *out, size_t cap, size_t *out_len)
{
    return build_full_packet(m, out, cap, out_len, 0, 0);
}

/* Decode DNS name with compression pointer loop protection */
static int decode_dns_name(const uint8_t *pkt, size_t pkt_len, size_t pos,
                           char *out, size_t out_cap, size_t *next_pos)
{
    size_t cur = pos;
    size_t out_len = 0;
    int jumped = 0;
    int jumps = 0;

    while (cur < pkt_len) {
        uint8_t l = pkt[cur];
        if (l == 0) {
            if (!jumped && next_pos) *next_pos = cur + 1;
            out[out_len] = '\0';
            return 0;
        }
        if ((l & 0xC0u) == 0xC0u) {
            if (cur + 1 >= pkt_len) return -1;
            if (++jumps > 10) return -1;
            if (!jumped && next_pos) *next_pos = cur + 2;
            jumped = 1;
            cur = (size_t)(((uint16_t)(l & 0x3Fu) << 8) | pkt[cur + 1]);
            continue;
        }
        if ((l & 0xC0u) != 0) return -1;
        cur++;
        if (cur + l > pkt_len) return -1;
        if (out_len > 0) {
            if (out_len + 1 >= out_cap) return -1;
            out[out_len++] = '.';
        }
        if (out_len + l >= out_cap) return -1;
        memcpy(out + out_len, pkt + cur, l);
        out_len += l;
        cur += l;
    }
    return -1;
}

int ap_mdns_handle_query(const ap_mdns_t *m,
                         const uint8_t *query, size_t qlen,
                         uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    uint16_t flags, qdcount, i;
    size_t pos;
    int want_services = 0, want_ap_ptr = 0, want_raop_ptr = 0;
    int want_ap_srv = 0, want_ap_txt = 0;
    int want_raop_srv = 0, want_raop_txt = 0;
    int want_a = 0;
    char raop_inst[96];
    char ap_inst_fqdn[128];
    char raop_inst_fqdn[160];

    *resp_len = 0;
    if (!query || qlen < 12 || resp_cap < 12) return -1;

    flags = ap_read_be16(query + 2);
    if ((flags & 0x8000u) != 0) {
        return 0; /* Response packet, ignore */
    }
    qdcount = ap_read_be16(query + 4);
    if (qdcount == 0) return 0;

    format_raop_inst(m, raop_inst);
    snprintf(ap_inst_fqdn, sizeof(ap_inst_fqdn), "%s._airplay._tcp.local", m->name);
    snprintf(raop_inst_fqdn, sizeof(raop_inst_fqdn), "%s._raop._tcp.local", raop_inst);

    pos = 12;
    for (i = 0; i < qdcount; i++) {
        char qname[256];
        size_t next = 0;
        uint16_t qtype;

        if (decode_dns_name(query, qlen, pos, qname, sizeof(qname), &next) != 0) {
            return -1;
        }
        if (next + 4 > qlen) return -1;
        qtype = ap_read_be16(query + next);
        pos = next + 4;

        if (ap_strcasecmp(qname, "_services._dns-sd._udp.local") == 0 &&
            (qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY)) {
            want_services = 1;
        } else if (ap_strcasecmp(qname, "_airplay._tcp.local") == 0 &&
                   (qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY)) {
            want_ap_ptr = 1;
            want_ap_srv = 1;
            want_ap_txt = 1;
            want_a = 1;
        } else if (ap_strcasecmp(qname, "_raop._tcp.local") == 0 &&
                   (qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY)) {
            want_raop_ptr = 1;
            want_raop_srv = 1;
            want_raop_txt = 1;
            want_a = 1;
        } else if (ap_strcasecmp(qname, ap_inst_fqdn) == 0) {
            if (qtype == DNS_TYPE_SRV || qtype == DNS_TYPE_ANY) { want_ap_srv = 1; want_a = 1; }
            if (qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY) want_ap_txt = 1;
        } else if (ap_strcasecmp(qname, raop_inst_fqdn) == 0) {
            if (qtype == DNS_TYPE_SRV || qtype == DNS_TYPE_ANY) { want_raop_srv = 1; want_a = 1; }
            if (qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY) want_raop_txt = 1;
        } else if (ap_strcasecmp(qname, m->hostname) == 0 &&
                   (qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY)) {
            want_a = 1;
        }
    }

    if (!want_services && !want_ap_ptr && !want_raop_ptr &&
        !want_ap_srv && !want_ap_txt && !want_raop_srv && !want_raop_txt && !want_a) {
        return 0;
    }

    {
        pkt_w_t w;
        const char *ap_svc[] = { "_airplay", "_tcp", "local" };
        const char *raop_svc[] = { "_raop", "_tcp", "local" };
        const char *ap_full[4] = { m->name, "_airplay", "_tcp", "local" };
        const char *raop_full[4] = { raop_inst, "_raop", "_tcp", "local" };

        init_resp_hdr(&w, resp, resp_cap);
        if (want_services) {
            if (add_ptr_rr(&w, "_services._dns-sd._udp.local", ap_svc, 3, MDNS_TTL_PTR) != 0) return -1;
            if (add_ptr_rr(&w, "_services._dns-sd._udp.local", raop_svc, 3, MDNS_TTL_PTR) != 0) return -1;
        }
        if (want_ap_ptr) {
            if (add_ptr_rr(&w, "_airplay._tcp.local", ap_full, 4, MDNS_TTL_PTR) != 0) return -1;
        }
        if (want_raop_ptr) {
            if (add_ptr_rr(&w, "_raop._tcp.local", raop_full, 4, MDNS_TTL_PTR) != 0) return -1;
        }
        if (want_ap_srv) {
            if (add_srv_rr(&w, ap_full, 4, m->hostname, m->port, MDNS_TTL_HOST) != 0) return -1;
        }
        if (want_ap_txt) {
            if (add_txt_rr(&w, ap_full, 4, m->airplay_txt, m->airplay_txt_len, MDNS_TTL_PTR) != 0) return -1;
        }
        if (want_raop_srv) {
            if (add_srv_rr(&w, raop_full, 4, m->hostname, m->port, MDNS_TTL_HOST) != 0) return -1;
        }
        if (want_raop_txt) {
            if (add_txt_rr(&w, raop_full, 4, m->raop_txt, m->raop_txt_len, MDNS_TTL_PTR) != 0) return -1;
        }
        if (want_a) {
            if (add_a_rr(&w, m->hostname, m->ipv4_be, MDNS_TTL_HOST) != 0) return -1;
        }
        finalize_resp_hdr(&w, resp_len);
    }
    return 1;
}

int ap_mdns_open(ap_mdns_t *m)
{
    int sock, one = 1, ttl = 255;
    int fl;
    struct sockaddr_in addr;
    struct ip_mreq mreq;

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        AP_ERR("mdns", "socket failed: %s", strerror(errno));
        return -1;
    }
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(AP_MDNS_PORT);

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        AP_ERR("mdns", "bind :5353 failed: %s", strerror(errno));
        close(sock);
        return -1;
    }

    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = inet_addr(MDNS_GROUP_IP);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        AP_ERR("mdns", "IP_ADD_MEMBERSHIP failed: %s", strerror(errno));
    }
    setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

    fl = fcntl(sock, F_GETFL, 0);
    if (fl >= 0) fcntl(sock, F_SETFL, fl | O_NONBLOCK);

    m->sock = sock;
    AP_INFO("mdns", "advertising '%s' (%s) on UDP :5353", m->name, m->hostname);
    return 0;
}

static int mdns_send_mcast(const ap_mdns_t *m, const uint8_t *pkt, size_t len)
{
    struct sockaddr_in dst;
    if (m->sock < 0) return -1;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = inet_addr(MDNS_GROUP_IP);
    dst.sin_port = htons(AP_MDNS_PORT);
    return (sendto(m->sock, pkt, len, 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0) ? 0 : -1;
}

int ap_mdns_send_announce(const ap_mdns_t *m)
{
    uint8_t buf[AP_MDNS_MAX_PACKET];
    size_t len = 0;
    if (ap_mdns_build_announce(m, buf, sizeof(buf), &len) != 0) return -1;
    return mdns_send_mcast(m, buf, len);
}

int ap_mdns_send_goodbye(const ap_mdns_t *m)
{
    uint8_t buf[AP_MDNS_MAX_PACKET];
    size_t len = 0;
    if (ap_mdns_build_goodbye(m, buf, sizeof(buf), &len) != 0) return -1;
    return mdns_send_mcast(m, buf, len);
}

void ap_mdns_poll_read(ap_mdns_t *m)
{
    uint8_t qbuf[AP_MDNS_MAX_PACKET];
    uint8_t rbuf[AP_MDNS_MAX_PACKET];
    size_t rlen = 0;
    ssize_t n;

    if (m->sock < 0) return;
    while ((n = recv(m->sock, qbuf, sizeof(qbuf), 0)) > 0) {
        if (ap_mdns_handle_query(m, qbuf, (size_t)n, rbuf, sizeof(rbuf), &rlen) == 1 && rlen > 0) {
            (void)mdns_send_mcast(m, rbuf, rlen);
        }
    }
}

void ap_mdns_close(ap_mdns_t *m)
{
    if (m->sock >= 0) {
        (void)ap_mdns_send_goodbye(m);
        close(m->sock);
        m->sock = -1;
    }
}
