/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Zero-dependency mDNS / DNS-SD responder (UDP 5353, 224.0.0.251).
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AP_MDNS_H
#define AP_MDNS_H

#include <stddef.h>
#include <stdint.h>

#define AP_MDNS_MAX_PACKET 1472
#define AP_MDNS_PORT       5353

typedef struct {
    char name[64];          /* e.g. "DJI Goggles 3" */
    char hostname[64];      /* e.g. "dji-goggles-3.local" */
    uint8_t mac[6];
    char pk_hex[65];        /* 32-byte Ed25519 pubkey in lowercase hex */
    uint32_t ipv4_be;       /* network byte order */
    uint16_t port;          /* AirPlay/RAOP RTSP port */

    uint8_t airplay_txt[512];
    size_t airplay_txt_len;
    uint8_t raop_txt[512];
    size_t raop_txt_len;

    int sock;
} ap_mdns_t;

int  ap_mdns_config(ap_mdns_t *m,
                    const char *name,
                    const uint8_t mac[6],
                    const uint8_t ed_pk[32],
                    uint32_t ipv4_be,
                    uint16_t port);

/* Pure buffer helpers (unit-testable without sockets) */
int ap_mdns_build_announce(const ap_mdns_t *m, uint8_t *out, size_t cap, size_t *out_len);
int ap_mdns_build_goodbye(const ap_mdns_t *m, uint8_t *out, size_t cap, size_t *out_len);
int ap_mdns_handle_query(const ap_mdns_t *m,
                         const uint8_t *query, size_t qlen,
                         uint8_t *resp, size_t resp_cap, size_t *resp_len);

const uint8_t *ap_mdns_get_airplay_txt(const ap_mdns_t *m, size_t *len);
const uint8_t *ap_mdns_get_raop_txt(const ap_mdns_t *m, size_t *len);

/* Live UDP 5353 multicast socket */
int  ap_mdns_open(ap_mdns_t *m);
int  ap_mdns_send_announce(const ap_mdns_t *m);
int  ap_mdns_send_goodbye(const ap_mdns_t *m);
void ap_mdns_poll_read(ap_mdns_t *m);
void ap_mdns_close(ap_mdns_t *m);

#endif /* AP_MDNS_H */
