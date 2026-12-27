/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Copyright (C) 2026 airplay-g3 contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AP_UTIL_H
#define AP_UTIL_H

#include <stddef.h>
#include <stdint.h>

#define AP_LOG_ERR  0
#define AP_LOG_INFO 1
#define AP_LOG_DBG  2

extern int g_ap_log_level;

void ap_log_msg(int level, const char *tag, const char *fmt, ...);

#define AP_ERR(tag, ...)  do { if (g_ap_log_level >= AP_LOG_ERR)  ap_log_msg(AP_LOG_ERR,  (tag), __VA_ARGS__); } while (0)
#define AP_INFO(tag, ...) do { if (g_ap_log_level >= AP_LOG_INFO) ap_log_msg(AP_LOG_INFO, (tag), __VA_ARGS__); } while (0)
#define AP_DBG(tag, ...)  do { if (g_ap_log_level >= AP_LOG_DBG)  ap_log_msg(AP_LOG_DBG,  (tag), __VA_ARGS__); } while (0)

uint16_t ap_read_le16(const uint8_t *p);
uint32_t ap_read_le32(const uint8_t *p);
uint64_t ap_read_le64(const uint8_t *p);
float    ap_read_le_f32(const uint8_t *p);

void ap_write_le16(uint8_t *p, uint16_t v);
void ap_write_le32(uint8_t *p, uint32_t v);
void ap_write_le64(uint8_t *p, uint64_t v);

uint16_t ap_read_be16(const uint8_t *p);
uint32_t ap_read_be32(const uint8_t *p);
uint64_t ap_read_be64(const uint8_t *p);

void ap_write_be16(uint8_t *p, uint16_t v);
void ap_write_be32(uint8_t *p, uint32_t v);
void ap_write_be64(uint8_t *p, uint64_t v);

void ap_hex_encode(const uint8_t *in, size_t len, char *out, int upper);
int  ap_hex_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap);

void ap_format_mac_colon(const uint8_t mac[6], char out[18]);
void ap_format_mac_compact(const uint8_t mac[6], char out[13]);
int  ap_parse_mac(const char *s, uint8_t mac[6]);

int ap_random_bytes(uint8_t *buf, size_t len);
void ap_zero_mem(void *ptr, size_t len);

/* NTP Q32.32 time (seconds since 1900-01-01 in upper 32 bits) */
uint64_t ap_ntp_now_q32_32(void);
uint64_t ap_ntp_q32_32_to_us(uint64_t ntp_q32_32);

/* Case-insensitive ASCII compare helpers */
int ap_strncasecmp(const char *a, const char *b, size_t n);
int ap_strcasecmp(const char *a, const char *b);

#endif /* AP_UTIL_H */
