/*
 * airplay-g3 unit test: zero-dependency mDNS/DNS-SD packet builder & query responder.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "airplay_g3.h"
#include "mdns.h"
#include "util.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int find_bytes(const uint8_t *hay, size_t hlen, const void *needle, size_t nlen)
{
    size_t i;
    if (nlen > hlen) return 0;
    for (i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static size_t build_query(uint8_t *out, const char *name, uint16_t qtype)
{
    size_t pos = 12;
    const char *p = name;
    memset(out, 0, 12);
    ap_write_be16(out + 4, 1); /* QDCOUNT = 1 */
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        out[pos++] = (uint8_t)l;
        memcpy(out + pos, p, l);
        pos += l;
        if (!dot) break;
        p = dot + 1;
    }
    out[pos++] = 0;
    ap_write_be16(out + pos, qtype);
    ap_write_be16(out + pos + 2, 1); /* IN */
    return pos + 4;
}

static void test_announce_and_goodbye(void)
{
    ap_mdns_t m;
    const uint8_t mac[6] = { 0x02, 0x44, 0x4A, 0x49, 0x47, 0x33 };
    uint8_t pk[32];
    uint8_t pkt[AP_MDNS_MAX_PACKET];
    size_t len = 0;
    uint32_t ip = htonl(0xC0A8012A); /* 192.168.1.42 */

    memset(pk, 0xAB, sizeof(pk));
    assert(ap_mdns_config(&m, AP_DEFAULT_NAME, mac, pk, ip, 7000) == 0);
    assert(strcmp(m.name, "DJI Goggles 3") == 0);
    assert(strcmp(m.hostname, "dji-goggles-3.local") == 0);

    assert(ap_mdns_build_announce(&m, pkt, sizeof(pkt), &len) == 0);
    assert(len > 100 && len <= AP_MDNS_MAX_PACKET);
    assert((pkt[2] & 0x84) == 0x84); /* QR=1, AA=1 */
    assert(ap_read_be16(pkt + 6) == 9); /* 4 PTR + 2 SRV + 2 TXT + 1 A */
    assert(find_bytes(pkt, len, "DJI Goggles 3", 13));
    assert(find_bytes(pkt, len, "02444A494733@DJI Goggles 3", 26));
    assert(find_bytes(pkt, len, "_airplay", 8));
    assert(find_bytes(pkt, len, "_raop", 5));
    assert(find_bytes(pkt, len, "dji-goggles-3", 13));
    assert(find_bytes(pkt, len, &ip, 4));
    assert(find_bytes(pkt, len, "features=0x5A7FFFF7,0x1E", 24));
    assert(find_bytes(pkt, len, "model=AppleTV3,2", 16));
    printf("  [OK] startup announce (%zu bytes, 9 RRs for 'DJI Goggles 3')\n", len);

    /* Goodbye must have TTL=0 for every record */
    assert(ap_mdns_build_goodbye(&m, pkt, sizeof(pkt), &len) == 0);
    assert(ap_read_be16(pkt + 6) == 9);
    {
        /* Walk records and check TTL == 0 */
        size_t pos = 12;
        uint16_t i;
        for (i = 0; i < 9; i++) {
            while (pkt[pos] != 0) pos += 1 + pkt[pos];
            pos++;
            assert(ap_read_be32(pkt + pos + 4) == 0);
            pos += 10 + ap_read_be16(pkt + pos + 8);
        }
        assert(pos == len);
    }
    printf("  [OK] goodbye packet (all 9 RRs have TTL=0)\n");
}

static void test_queries_and_malformed(void)
{
    ap_mdns_t m;
    const uint8_t mac[6] = { 0x02, 0x44, 0x4A, 0x49, 0x47, 0x33 };
    uint8_t pk[32] = {0};
    uint8_t q[256], resp[AP_MDNS_MAX_PACKET];
    size_t qlen, rlen = 0;

    assert(ap_mdns_config(&m, AP_DEFAULT_NAME, mac, pk, htonl(0x7F000001), 7000) == 0);

    qlen = build_query(q, "_airplay._tcp.local", 12);
    assert(ap_mdns_handle_query(&m, q, qlen, resp, sizeof(resp), &rlen) == 1);
    assert(ap_read_be16(resp + 6) == 4); /* PTR + SRV + TXT + A */

    qlen = build_query(q, "_raop._tcp.local", 12);
    assert(ap_mdns_handle_query(&m, q, qlen, resp, sizeof(resp), &rlen) == 1);
    assert(ap_read_be16(resp + 6) == 4);

    qlen = build_query(q, "_services._dns-sd._udp.local", 12);
    assert(ap_mdns_handle_query(&m, q, qlen, resp, sizeof(resp), &rlen) == 1);
    assert(ap_read_be16(resp + 6) == 2);

    qlen = build_query(q, "dji-goggles-3.local", 1);
    assert(ap_mdns_handle_query(&m, q, qlen, resp, sizeof(resp), &rlen) == 1);
    assert(ap_read_be16(resp + 6) == 1);

    qlen = build_query(q, "_http._tcp.local", 12);
    assert(ap_mdns_handle_query(&m, q, qlen, resp, sizeof(resp), &rlen) == 0);

    /* Truncated/invalid packets must not crash */
    assert(ap_mdns_handle_query(&m, q, 4, resp, sizeof(resp), &rlen) == -1);
    /* Self-referential DNS compression pointer loop */
    memset(q, 0, 16);
    ap_write_be16(q + 4, 1);
    q[12] = 0xC0;
    q[13] = 0x0C;
    assert(ap_mdns_handle_query(&m, q, 16, resp, sizeof(resp), &rlen) == -1);
    printf("  [OK] PTR/SRV/TXT/A query handling + loop/truncation safety\n");
}

int main(void)
{
    printf("test_mdns:\n");
    test_announce_and_goodbye();
    test_queries_and_malformed();
    printf("test_mdns PASSED\n");
    return 0;
}
