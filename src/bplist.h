/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Zero-malloc fixed-arena Apple binary plist (bplist00) parser and encoder.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef AP_BPLIST_H
#define AP_BPLIST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AP_BPLIST_MAX_NODES   192
#define AP_BPLIST_ARENA_SIZE  8192

typedef enum {
    AP_BP_NONE = 0,
    AP_BP_BOOL,
    AP_BP_INT,
    AP_BP_REAL,
    AP_BP_DATA,
    AP_BP_STRING,
    AP_BP_ARRAY,
    AP_BP_DICT
} ap_bp_type_t;

typedef struct {
    ap_bp_type_t type;
    union {
        bool b;
        uint64_t u;
        double d;
        struct {
            uint32_t off;
            uint32_t len;
        } buf;
        struct {
            uint16_t start; /* Index into doc->refs[] */
            uint16_t count; /* Element count (dict stores key+val pairs: 2*count refs) */
        } col;
    } v;
} ap_bp_node_t;

typedef struct {
    ap_bp_node_t nodes[AP_BPLIST_MAX_NODES];
    uint16_t node_count;
    uint16_t refs[AP_BPLIST_MAX_NODES * 2];
    uint16_t ref_count;
    uint8_t arena[AP_BPLIST_ARENA_SIZE];
    uint32_t arena_used;
    int root; /* Index into nodes[], or -1 */
} ap_bp_doc_t;

/* Parser */
void ap_bp_init(ap_bp_doc_t *doc);
int  ap_bp_parse(ap_bp_doc_t *doc, const uint8_t *data, size_t len);

/* Read helpers (return -1 if missing or wrong type) */
int ap_bp_dict_get(const ap_bp_doc_t *doc, int dict_idx, const char *key);
int ap_bp_array_len(const ap_bp_doc_t *doc, int arr_idx);
int ap_bp_array_get(const ap_bp_doc_t *doc, int arr_idx, int elem_idx);

int ap_bp_get_bool(const ap_bp_doc_t *doc, int idx, bool *out);
int ap_bp_get_uint(const ap_bp_doc_t *doc, int idx, uint64_t *out);
int ap_bp_get_real(const ap_bp_doc_t *doc, int idx, double *out);
int ap_bp_get_string(const ap_bp_doc_t *doc, int idx, const char **out, size_t *out_len);
int ap_bp_get_data(const ap_bp_doc_t *doc, int idx, const uint8_t **out, size_t *out_len);

/* Builder helpers (return new node index or -1 on arena/node overflow) */
int ap_bp_new_bool(ap_bp_doc_t *doc, bool v);
int ap_bp_new_uint(ap_bp_doc_t *doc, uint64_t v);
int ap_bp_new_real(ap_bp_doc_t *doc, double v);
int ap_bp_new_string(ap_bp_doc_t *doc, const char *s);
int ap_bp_new_data(ap_bp_doc_t *doc, const uint8_t *data, size_t len);
int ap_bp_new_array(ap_bp_doc_t *doc, const int *items, size_t count);
int ap_bp_new_dict(ap_bp_doc_t *doc, const int *keys, const int *vals, size_t count);

/* Convenience builders for small fixed-capacity dicts/arrays */
typedef struct {
    int keys[32];
    int vals[32];
    size_t count;
} ap_bp_dict_builder_t;

void ap_bp_db_init(ap_bp_dict_builder_t *db);
int  ap_bp_db_set(ap_bp_doc_t *doc, ap_bp_dict_builder_t *db, const char *key, int val_idx);
int  ap_bp_db_finish(ap_bp_doc_t *doc, const ap_bp_dict_builder_t *db);

/* Encode doc->root into bplist00 format */
int ap_bp_encode(const ap_bp_doc_t *doc, uint8_t *out, size_t out_cap, size_t *out_len);

#endif /* AP_BPLIST_H */
