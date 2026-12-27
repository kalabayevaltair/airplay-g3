/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Copyright (C) 2026 airplay-g3 contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define NTP_UNIX_EPOCH_OFFSET 2208988800ULL

int g_ap_log_level = AP_LOG_INFO;

void ap_log_msg(int level, const char *tag, const char *fmt, ...)
{
    const char *lvl = "I";
    va_list ap;

    if (level == AP_LOG_ERR) {
        lvl = "E";
    } else if (level == AP_LOG_DBG) {
        lvl = "D";
    }

    fprintf(stderr, "[%s][%s] ", lvl, tag ? tag : "ap");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

uint16_t ap_read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t ap_read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

uint64_t ap_read_le64(const uint8_t *p)
{
    return (uint64_t)ap_read_le32(p) |
           ((uint64_t)ap_read_le32(p + 4) << 32);
}

float ap_read_le_f32(const uint8_t *p)
{
    uint32_t bits = ap_read_le32(p);
    float f = 0.0f;
    memcpy(&f, &bits, sizeof(f));
    return f;
}

void ap_write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

void ap_write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

void ap_write_le64(uint8_t *p, uint64_t v)
{
    ap_write_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    ap_write_le32(p + 4, (uint32_t)(v >> 32));
}

uint16_t ap_read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

uint32_t ap_read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

uint64_t ap_read_be64(const uint8_t *p)
{
    return ((uint64_t)ap_read_be32(p) << 32) |
           (uint64_t)ap_read_be32(p + 4);
}

void ap_write_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

void ap_write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

void ap_write_be64(uint8_t *p, uint64_t v)
{
    ap_write_be32(p, (uint32_t)(v >> 32));
    ap_write_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

void ap_hex_encode(const uint8_t *in, size_t len, char *out, int upper)
{
    static const char hex_lo[] = "0123456789abcdef";
    static const char hex_hi[] = "0123456789ABCDEF";
    const char *tab = upper ? hex_hi : hex_lo;
    size_t i;

    for (i = 0; i < len; i++) {
        out[i * 2] = tab[(in[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = tab[in[i] & 0x0Fu];
    }
    out[len * 2] = '\0';
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int ap_hex_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap)
{
    size_t i;
    if ((in_len & 1u) != 0 || (in_len / 2) > out_cap) {
        return -1;
    }
    for (i = 0; i < in_len / 2; i++) {
        int hi = hex_nibble(in[i * 2]);
        int lo = hex_nibble(in[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(in_len / 2);
}

void ap_format_mac_colon(const uint8_t mac[6], char out[18])
{
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void ap_format_mac_compact(const uint8_t mac[6], char out[13])
{
    snprintf(out, 13, "%02X%02X%02X%02X%02X%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

int ap_parse_mac(const char *s, uint8_t mac[6])
{
    unsigned int b[6];
    int n = 0;
    if (!s) {
        return -1;
    }
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%n",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &n) == 6 &&
        s[n] == '\0') {
        int i;
        for (i = 0; i < 6; i++) {
            mac[i] = (uint8_t)b[i];
        }
        return 0;
    }
    if (strlen(s) == 12 && ap_hex_decode(s, 12, mac, 6) == 6) {
        return 0;
    }
    return -1;
}

int ap_random_bytes(uint8_t *buf, size_t len)
{
    int fd;
    size_t got = 0;

    if (len == 0) {
        return 0;
    }
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

void ap_zero_mem(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

uint64_t ap_ntp_now_q32_32(void)
{
    struct timespec ts;
    uint64_t sec, frac;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    sec = (uint64_t)ts.tv_sec + NTP_UNIX_EPOCH_OFFSET;
    frac = ((uint64_t)ts.tv_nsec << 32) / 1000000000ULL;
    return (sec << 32) | (frac & 0xFFFFFFFFULL);
}

uint64_t ap_ntp_q32_32_to_us(uint64_t ntp_q32_32)
{
    uint64_t sec = ntp_q32_32 >> 32;
    uint64_t frac = ntp_q32_32 & 0xFFFFFFFFULL;
    return sec * 1000000ULL + ((frac * 1000000ULL) >> 32);
}

static int ascii_lower(int c)
{
    if (c >= 'A' && c <= 'Z') return c + ('a' - 'A');
    return c;
}

int ap_strncasecmp(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        int ca = ascii_lower((unsigned char)a[i]);
        int cb = ascii_lower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (ca == 0) return 0;
    }
    return 0;
}

int ap_strcasecmp(const char *a, const char *b)
{
    while (*a && *b) {
        int ca = ascii_lower((unsigned char)*a);
        int cb = ascii_lower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return ascii_lower((unsigned char)*a) - ascii_lower((unsigned char)*b);
}
