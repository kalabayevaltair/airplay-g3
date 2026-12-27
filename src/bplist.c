/*
 * airplay-g3 — minimalist AirPlay Screen Mirroring receiver (video-only MVP)
 * Zero-malloc fixed-arena Apple binary plist (bplist00) parser and encoder.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "bplist.h"
#include "util.h"

#include <string.h>

#define BP_HEADER_LEN  8
#define BP_TRAILER_LEN 32
#define BP_MAX_DEPTH   16

void ap_bp_init(ap_bp_doc_t *doc)
{
    doc->node_count = 0;
    doc->ref_count = 0;
    doc->arena_used = 0;
    doc->root = -1;
}

static int alloc_node(ap_bp_doc_t *doc, ap_bp_type_t type)
{
    int idx;
    if (doc->node_count >= AP_BPLIST_MAX_NODES) {
        return -1;
    }
    idx = (int)doc->node_count++;
    memset(&doc->nodes[idx], 0, sizeof(doc->nodes[idx]));
    doc->nodes[idx].type = type;
    return idx;
}

static int arena_copy(ap_bp_doc_t *doc, const uint8_t *src, size_t len, uint32_t *out_off)
{
    if (len > AP_BPLIST_ARENA_SIZE - doc->arena_used) {
        return -1;
    }
    *out_off = doc->arena_used;
    if (len > 0) {
        memcpy(doc->arena + doc->arena_used, src, len);
    }
    doc->arena_used += (uint32_t)len;
    return 0;
}

static int read_be_var(const uint8_t *p, size_t width, uint64_t *out)
{
    uint64_t v = 0;
    size_t i;
    if (width == 0 || width > 8) {
        return -1;
    }
    for (i = 0; i < width; i++) {
        v = (v << 8) | p[i];
    }
    *out = v;
    return 0;
}

typedef struct {
    const uint8_t *data;
    size_t len;
    uint8_t offset_int_size;
    uint8_t obj_ref_size;
    uint64_t num_objects;
    uint64_t offset_table_off;
    int visiting[AP_BPLIST_MAX_NODES];
} parse_ctx_t;

static int parse_count(const parse_ctx_t *pc, size_t pos, uint8_t low_nib,
                       uint64_t *out_count, size_t *out_payload_pos)
{
    if (low_nib != 0x0Fu) {
        *out_count = low_nib;
        *out_payload_pos = pos + 1;
        return 0;
    }
    if (pos + 2 > pc->offset_table_off) {
        return -1;
    }
    {
        uint8_t m = pc->data[pos + 1];
        if ((m & 0xF0u) != 0x10u) {
            return -1;
        }
        uint8_t exp = (uint8_t)(m & 0x0Fu);
        if (exp > 3) {
            return -1;
        }
        size_t w = (size_t)1u << exp;
        if (pos + 2 + w > pc->offset_table_off) {
            return -1;
        }
        if (read_be_var(pc->data + pos + 2, w, out_count) != 0) {
            return -1;
        }
        *out_payload_pos = pos + 2 + w;
        return 0;
    }
}

static int parse_object(ap_bp_doc_t *doc, parse_ctx_t *pc, uint64_t obj_idx, int depth)
{
    uint64_t off_val = 0;
    size_t pos, payload_pos;
    uint8_t marker, hi, lo;

    if (depth > BP_MAX_DEPTH || obj_idx >= pc->num_objects) {
        return -1;
    }
    if (pc->offset_int_size == 0 || pc->offset_int_size > 8) {
        return -1;
    }
    {
        size_t ot_entry = (size_t)pc->offset_table_off + (size_t)obj_idx * pc->offset_int_size;
        if (ot_entry + pc->offset_int_size > pc->len - BP_TRAILER_LEN) {
            return -1;
        }
        if (read_be_var(pc->data + ot_entry, pc->offset_int_size, &off_val) != 0) {
            return -1;
        }
    }
    if (off_val < BP_HEADER_LEN || off_val >= pc->offset_table_off) {
        return -1;
    }

    pos = (size_t)off_val;
    marker = pc->data[pos];
    hi = (uint8_t)(marker >> 4);
    lo = (uint8_t)(marker & 0x0Fu);

    switch (hi) {
    case 0x00: {
        int idx;
        if (lo == 0x08 || lo == 0x09) {
            idx = alloc_node(doc, AP_BP_BOOL);
            if (idx < 0) return -1;
            doc->nodes[idx].v.b = (lo == 0x09);
            return idx;
        }
        if (lo == 0x00) {
            idx = alloc_node(doc, AP_BP_NONE);
            return idx;
        }
        return -1;
    }
    case 0x01: { /* Integer */
        uint64_t val = 0;
        size_t w;
        int idx;
        if (lo > 4) return -1;
        w = (size_t)1u << lo;
        if (pos + 1 + w > pc->offset_table_off) return -1;
        if (w == 16) {
            /* Apple encodes unsigned 64-bit ints with bit 63 set as 16-byte BE */
            val = ap_read_be64(pc->data + pos + 1 + 8);
        } else {
            if (read_be_var(pc->data + pos + 1, w, &val) != 0) return -1;
        }
        idx = alloc_node(doc, AP_BP_INT);
        if (idx < 0) return -1;
        doc->nodes[idx].v.u = val;
        return idx;
    }
    case 0x02: { /* Real */
        double d = 0.0;
        int idx;
        if (lo == 2) {
            uint32_t bits;
            float f;
            if (pos + 5 > pc->offset_table_off) return -1;
            bits = ap_read_be32(pc->data + pos + 1);
            memcpy(&f, &bits, sizeof(f));
            d = (double)f;
        } else if (lo == 3) {
            uint64_t bits;
            if (pos + 9 > pc->offset_table_off) return -1;
            bits = ap_read_be64(pc->data + pos + 1);
            memcpy(&d, &bits, sizeof(d));
        } else {
            return -1;
        }
        idx = alloc_node(doc, AP_BP_REAL);
        if (idx < 0) return -1;
        doc->nodes[idx].v.d = d;
        return idx;
    }
    case 0x04: { /* Data */
        uint64_t count = 0;
        uint32_t off = 0;
        int idx;
        if (parse_count(pc, pos, lo, &count, &payload_pos) != 0) return -1;
        if (count > pc->offset_table_off - payload_pos) return -1;
        if (arena_copy(doc, pc->data + payload_pos, (size_t)count, &off) != 0) return -1;
        idx = alloc_node(doc, AP_BP_DATA);
        if (idx < 0) return -1;
        doc->nodes[idx].v.buf.off = off;
        doc->nodes[idx].v.buf.len = (uint32_t)count;
        return idx;
    }
    case 0x05: { /* ASCII string */
        uint64_t count = 0;
        uint32_t off = 0;
        uint8_t nul = 0;
        uint32_t nul_off = 0;
        int idx;
        if (parse_count(pc, pos, lo, &count, &payload_pos) != 0) return -1;
        if (count > pc->offset_table_off - payload_pos) return -1;
        if (arena_copy(doc, pc->data + payload_pos, (size_t)count, &off) != 0) return -1;
        if (arena_copy(doc, &nul, 1, &nul_off) != 0) return -1;
        idx = alloc_node(doc, AP_BP_STRING);
        if (idx < 0) return -1;
        doc->nodes[idx].v.buf.off = off;
        doc->nodes[idx].v.buf.len = (uint32_t)count;
        return idx;
    }
    case 0x06: { /* UTF-16BE string (down-convert BMP ASCII/Latin-1/UTF-8) */
        uint64_t count = 0;
        uint32_t off = 0;
        uint64_t i;
        int idx;
        if (parse_count(pc, pos, lo, &count, &payload_pos) != 0) return -1;
        if (count > (pc->offset_table_off - payload_pos) / 2) return -1;
        off = doc->arena_used;
        for (i = 0; i < count; i++) {
            uint16_t ch = ap_read_be16(pc->data + payload_pos + (size_t)i * 2);
            if (doc->arena_used >= AP_BPLIST_ARENA_SIZE) return -1;
            doc->arena[doc->arena_used++] = (ch < 0x80u) ? (uint8_t)ch : '?';
        }
        if (doc->arena_used >= AP_BPLIST_ARENA_SIZE) return -1;
        doc->arena[doc->arena_used++] = '\0';
        idx = alloc_node(doc, AP_BP_STRING);
        if (idx < 0) return -1;
        doc->nodes[idx].v.buf.off = off;
        doc->nodes[idx].v.buf.len = (uint32_t)count;
        return idx;
    }
    case 0x0A: { /* Array */
        uint64_t count = 0, i;
        int idx;
        uint16_t start;
        uint16_t local_refs[AP_BPLIST_MAX_NODES];
        if (parse_count(pc, pos, lo, &count, &payload_pos) != 0) return -1;
        if (count > AP_BPLIST_MAX_NODES) return -1;
        if (pc->obj_ref_size == 0 || pc->obj_ref_size > 8) return -1;
        if (count > (pc->offset_table_off - payload_pos) / pc->obj_ref_size) return -1;
        for (i = 0; i < count; i++) {
            uint64_t ref_obj = 0;
            int child;
            if (read_be_var(pc->data + payload_pos + (size_t)i * pc->obj_ref_size,
                            pc->obj_ref_size, &ref_obj) != 0) {
                return -1;
            }
            if (ref_obj == obj_idx) return -1;
            child = parse_object(doc, pc, ref_obj, depth + 1);
            if (child < 0) return -1;
            local_refs[i] = (uint16_t)child;
        }
        if (count > (uint64_t)(AP_BPLIST_MAX_NODES * 2 - doc->ref_count)) return -1;
        start = doc->ref_count;
        for (i = 0; i < count; i++) {
            doc->refs[doc->ref_count++] = local_refs[i];
        }
        idx = alloc_node(doc, AP_BP_ARRAY);
        if (idx < 0) return -1;
        doc->nodes[idx].v.col.start = start;
        doc->nodes[idx].v.col.count = (uint16_t)count;
        return idx;
    }
    case 0x0D: { /* Dict */
        uint64_t count = 0, i;
        int idx;
        uint16_t start;
        uint16_t local_keys[AP_BPLIST_MAX_NODES];
        uint16_t local_vals[AP_BPLIST_MAX_NODES];
        if (parse_count(pc, pos, lo, &count, &payload_pos) != 0) return -1;
        if (count > AP_BPLIST_MAX_NODES) return -1;
        if (pc->obj_ref_size == 0 || pc->obj_ref_size > 8) return -1;
        if (count * 2 > (pc->offset_table_off - payload_pos) / pc->obj_ref_size) return -1;
        for (i = 0; i < count; i++) {
            uint64_t k_obj = 0, v_obj = 0;
            int k_idx, v_idx;
            if (read_be_var(pc->data + payload_pos + (size_t)i * pc->obj_ref_size,
                            pc->obj_ref_size, &k_obj) != 0) {
                return -1;
            }
            if (read_be_var(pc->data + payload_pos + (size_t)(count + i) * pc->obj_ref_size,
                            pc->obj_ref_size, &v_obj) != 0) {
                return -1;
            }
            if (k_obj == obj_idx || v_obj == obj_idx) return -1;
            k_idx = parse_object(doc, pc, k_obj, depth + 1);
            if (k_idx < 0 || doc->nodes[k_idx].type != AP_BP_STRING) return -1;
            v_idx = parse_object(doc, pc, v_obj, depth + 1);
            if (v_idx < 0) return -1;
            local_keys[i] = (uint16_t)k_idx;
            local_vals[i] = (uint16_t)v_idx;
        }
        if (count * 2 > (uint64_t)(AP_BPLIST_MAX_NODES * 2 - doc->ref_count)) return -1;
        start = doc->ref_count;
        for (i = 0; i < count; i++) {
            doc->refs[doc->ref_count++] = local_keys[i];
            doc->refs[doc->ref_count++] = local_vals[i];
        }
        idx = alloc_node(doc, AP_BP_DICT);
        if (idx < 0) return -1;
        doc->nodes[idx].v.col.start = start;
        doc->nodes[idx].v.col.count = (uint16_t)count;
        return idx;
    }
    default:
        return -1;
    }
}

int ap_bp_parse(ap_bp_doc_t *doc, const uint8_t *data, size_t len)
{
    parse_ctx_t pc;
    const uint8_t *tr;
    uint64_t top_obj;

    ap_bp_init(doc);
    if (!data || len < BP_HEADER_LEN + BP_TRAILER_LEN) {
        return -1;
    }
    if (memcmp(data, "bplist00", BP_HEADER_LEN) != 0) {
        return -1;
    }

    memset(&pc, 0, sizeof(pc));
    pc.data = data;
    pc.len = len;

    tr = data + len - BP_TRAILER_LEN;
    pc.offset_int_size = tr[6];
    pc.obj_ref_size = tr[7];
    pc.num_objects = ap_read_be64(tr + 8);
    top_obj = ap_read_be64(tr + 16);
    pc.offset_table_off = ap_read_be64(tr + 24);

    if (pc.num_objects == 0 || pc.num_objects > 4096) return -1;
    if (pc.offset_int_size == 0 || pc.offset_int_size > 8) return -1;
    if (pc.obj_ref_size == 0 || pc.obj_ref_size > 8) return -1;
    if (top_obj >= pc.num_objects) return -1;
    if (pc.offset_table_off < BP_HEADER_LEN || pc.offset_table_off >= len - BP_TRAILER_LEN) return -1;
    if (pc.num_objects > (len - BP_TRAILER_LEN - pc.offset_table_off) / pc.offset_int_size) return -1;

    doc->root = parse_object(doc, &pc, top_obj, 0);
    return (doc->root >= 0) ? 0 : -1;
}

static int valid_node(const ap_bp_doc_t *doc, int idx)
{
    return doc && idx >= 0 && idx < (int)doc->node_count;
}

int ap_bp_dict_get(const ap_bp_doc_t *doc, int dict_idx, const char *key)
{
    uint16_t i;
    size_t klen;
    if (!valid_node(doc, dict_idx) || !key || doc->nodes[dict_idx].type != AP_BP_DICT) {
        return -1;
    }
    klen = strlen(key);
    for (i = 0; i < doc->nodes[dict_idx].v.col.count; i++) {
        uint16_t base = (uint16_t)(doc->nodes[dict_idx].v.col.start + i * 2);
        const ap_bp_node_t *kn = &doc->nodes[doc->refs[base]];
        if (kn->type == AP_BP_STRING && kn->v.buf.len == klen &&
            memcmp(doc->arena + kn->v.buf.off, key, klen) == 0) {
            return (int)doc->refs[base + 1];
        }
    }
    return -1;
}

int ap_bp_array_len(const ap_bp_doc_t *doc, int arr_idx)
{
    if (!valid_node(doc, arr_idx) || doc->nodes[arr_idx].type != AP_BP_ARRAY) {
        return -1;
    }
    return (int)doc->nodes[arr_idx].v.col.count;
}

int ap_bp_array_get(const ap_bp_doc_t *doc, int arr_idx, int elem_idx)
{
    if (!valid_node(doc, arr_idx) || doc->nodes[arr_idx].type != AP_BP_ARRAY) {
        return -1;
    }
    if (elem_idx < 0 || elem_idx >= (int)doc->nodes[arr_idx].v.col.count) {
        return -1;
    }
    return (int)doc->refs[doc->nodes[arr_idx].v.col.start + elem_idx];
}

int ap_bp_get_bool(const ap_bp_doc_t *doc, int idx, bool *out)
{
    if (!valid_node(doc, idx) || doc->nodes[idx].type != AP_BP_BOOL) return -1;
    *out = doc->nodes[idx].v.b;
    return 0;
}

int ap_bp_get_uint(const ap_bp_doc_t *doc, int idx, uint64_t *out)
{
    if (!valid_node(doc, idx) || doc->nodes[idx].type != AP_BP_INT) return -1;
    *out = doc->nodes[idx].v.u;
    return 0;
}

int ap_bp_get_real(const ap_bp_doc_t *doc, int idx, double *out)
{
    if (!valid_node(doc, idx)) return -1;
    if (doc->nodes[idx].type == AP_BP_REAL) {
        *out = doc->nodes[idx].v.d;
        return 0;
    }
    if (doc->nodes[idx].type == AP_BP_INT) {
        *out = (double)doc->nodes[idx].v.u;
        return 0;
    }
    return -1;
}

int ap_bp_get_string(const ap_bp_doc_t *doc, int idx, const char **out, size_t *out_len)
{
    if (!valid_node(doc, idx) || doc->nodes[idx].type != AP_BP_STRING) return -1;
    *out = (const char *)(doc->arena + doc->nodes[idx].v.buf.off);
    if (out_len) *out_len = doc->nodes[idx].v.buf.len;
    return 0;
}

int ap_bp_get_data(const ap_bp_doc_t *doc, int idx, const uint8_t **out, size_t *out_len)
{
    if (!valid_node(doc, idx) || doc->nodes[idx].type != AP_BP_DATA) return -1;
    *out = doc->arena + doc->nodes[idx].v.buf.off;
    *out_len = doc->nodes[idx].v.buf.len;
    return 0;
}

/* Builder */

int ap_bp_new_bool(ap_bp_doc_t *doc, bool v)
{
    int idx = alloc_node(doc, AP_BP_BOOL);
    if (idx < 0) return -1;
    doc->nodes[idx].v.b = v;
    return idx;
}

int ap_bp_new_uint(ap_bp_doc_t *doc, uint64_t v)
{
    int idx = alloc_node(doc, AP_BP_INT);
    if (idx < 0) return -1;
    doc->nodes[idx].v.u = v;
    return idx;
}

int ap_bp_new_real(ap_bp_doc_t *doc, double v)
{
    int idx = alloc_node(doc, AP_BP_REAL);
    if (idx < 0) return -1;
    doc->nodes[idx].v.d = v;
    return idx;
}

int ap_bp_new_string(ap_bp_doc_t *doc, const char *s)
{
    size_t slen = strlen(s);
    uint32_t off = 0, nul_off = 0;
    uint8_t nul = 0;
    int idx;
    if (arena_copy(doc, (const uint8_t *)s, slen, &off) != 0) return -1;
    if (arena_copy(doc, &nul, 1, &nul_off) != 0) return -1;
    idx = alloc_node(doc, AP_BP_STRING);
    if (idx < 0) return -1;
    doc->nodes[idx].v.buf.off = off;
    doc->nodes[idx].v.buf.len = (uint32_t)slen;
    return idx;
}

int ap_bp_new_data(ap_bp_doc_t *doc, const uint8_t *data, size_t len)
{
    uint32_t off = 0;
    int idx;
    if (arena_copy(doc, data, len, &off) != 0) return -1;
    idx = alloc_node(doc, AP_BP_DATA);
    if (idx < 0) return -1;
    doc->nodes[idx].v.buf.off = off;
    doc->nodes[idx].v.buf.len = (uint32_t)len;
    return idx;
}

int ap_bp_new_array(ap_bp_doc_t *doc, const int *items, size_t count)
{
    uint16_t start;
    size_t i;
    int idx;
    if (count > (size_t)(AP_BPLIST_MAX_NODES * 2 - doc->ref_count)) return -1;
    start = doc->ref_count;
    for (i = 0; i < count; i++) {
        if (!valid_node(doc, items[i])) return -1;
        doc->refs[doc->ref_count++] = (uint16_t)items[i];
    }
    idx = alloc_node(doc, AP_BP_ARRAY);
    if (idx < 0) return -1;
    doc->nodes[idx].v.col.start = start;
    doc->nodes[idx].v.col.count = (uint16_t)count;
    return idx;
}

int ap_bp_new_dict(ap_bp_doc_t *doc, const int *keys, const int *vals, size_t count)
{
    uint16_t start;
    size_t i;
    int idx;
    if (count * 2 > (size_t)(AP_BPLIST_MAX_NODES * 2 - doc->ref_count)) return -1;
    start = doc->ref_count;
    for (i = 0; i < count; i++) {
        if (!valid_node(doc, keys[i]) || !valid_node(doc, vals[i])) return -1;
        doc->refs[doc->ref_count++] = (uint16_t)keys[i];
        doc->refs[doc->ref_count++] = (uint16_t)vals[i];
    }
    idx = alloc_node(doc, AP_BP_DICT);
    if (idx < 0) return -1;
    doc->nodes[idx].v.col.start = start;
    doc->nodes[idx].v.col.count = (uint16_t)count;
    return idx;
}

void ap_bp_db_init(ap_bp_dict_builder_t *db)
{
    db->count = 0;
}

int ap_bp_db_set(ap_bp_doc_t *doc, ap_bp_dict_builder_t *db, const char *key, int val_idx)
{
    int k_idx;
    if (db->count >= 32 || val_idx < 0) return -1;
    k_idx = ap_bp_new_string(doc, key);
    if (k_idx < 0) return -1;
    db->keys[db->count] = k_idx;
    db->vals[db->count] = val_idx;
    db->count++;
    return 0;
}

int ap_bp_db_finish(ap_bp_doc_t *doc, const ap_bp_dict_builder_t *db)
{
    return ap_bp_new_dict(doc, db->keys, db->vals, db->count);
}

/* Encoder */

typedef struct {
    uint8_t *out;
    size_t cap;
    size_t pos;
    uint8_t ref_size;
} enc_ctx_t;

static int enc_byte(enc_ctx_t *ec, uint8_t b)
{
    if (ec->pos >= ec->cap) return -1;
    ec->out[ec->pos++] = b;
    return 0;
}

static int enc_bytes(enc_ctx_t *ec, const uint8_t *p, size_t n)
{
    if (n > ec->cap - ec->pos) return -1;
    if (n > 0) memcpy(ec->out + ec->pos, p, n);
    ec->pos += n;
    return 0;
}

static int enc_be_var(enc_ctx_t *ec, uint64_t v, size_t width)
{
    size_t i;
    if (width > ec->cap - ec->pos) return -1;
    for (i = 0; i < width; i++) {
        size_t shift = (width - 1 - i) * 8;
        ec->out[ec->pos++] = (uint8_t)((v >> shift) & 0xFFu);
    }
    return 0;
}

static int enc_header_count(enc_ctx_t *ec, uint8_t hi_nib, size_t count)
{
    if (count < 15) {
        return enc_byte(ec, (uint8_t)((hi_nib << 4) | count));
    }
    if (enc_byte(ec, (uint8_t)((hi_nib << 4) | 0x0Fu)) != 0) return -1;
    if (count <= 0xFFu) {
        if (enc_byte(ec, 0x10u) != 0) return -1;
        return enc_byte(ec, (uint8_t)count);
    }
    if (count <= 0xFFFFu) {
        if (enc_byte(ec, 0x11u) != 0) return -1;
        return enc_be_var(ec, count, 2);
    }
    if (enc_byte(ec, 0x12u) != 0) return -1;
    return enc_be_var(ec, count, 4);
}

int ap_bp_encode(const ap_bp_doc_t *doc, uint8_t *out, size_t out_cap, size_t *out_len)
{
    enc_ctx_t ec;
    uint32_t offsets[AP_BPLIST_MAX_NODES];
    uint32_t num_obj;
    uint32_t i, ot_off, max_off;
    uint8_t off_size;

    if (!doc || !out || !out_len || !valid_node(doc, doc->root)) {
        return -1;
    }

    num_obj = doc->node_count;
    ec.out = out;
    ec.cap = out_cap;
    ec.pos = 0;
    ec.ref_size = (num_obj <= 255) ? 1 : 2;

    if (enc_bytes(&ec, (const uint8_t *)"bplist00", BP_HEADER_LEN) != 0) return -1;

    for (i = 0; i < num_obj; i++) {
        const ap_bp_node_t *n = &doc->nodes[i];
        offsets[i] = (uint32_t)ec.pos;
        switch (n->type) {
        case AP_BP_NONE:
            if (enc_byte(&ec, 0x00u) != 0) return -1;
            break;
        case AP_BP_BOOL:
            if (enc_byte(&ec, n->v.b ? 0x09u : 0x08u) != 0) return -1;
            break;
        case AP_BP_INT: {
            uint64_t v = n->v.u;
            if (v <= 0xFFu) {
                if (enc_byte(&ec, 0x10u) != 0 || enc_be_var(&ec, v, 1) != 0) return -1;
            } else if (v <= 0xFFFFu) {
                if (enc_byte(&ec, 0x11u) != 0 || enc_be_var(&ec, v, 2) != 0) return -1;
            } else if (v <= 0xFFFFFFFFu) {
                if (enc_byte(&ec, 0x12u) != 0 || enc_be_var(&ec, v, 4) != 0) return -1;
            } else if (v <= 0x7FFFFFFFFFFFFFFFULL) {
                if (enc_byte(&ec, 0x13u) != 0 || enc_be_var(&ec, v, 8) != 0) return -1;
            } else {
                /* 16-byte BE signed int representation for uint64 with high bit set */
                if (enc_byte(&ec, 0x14u) != 0 || enc_be_var(&ec, 0, 8) != 0 || enc_be_var(&ec, v, 8) != 0) {
                    return -1;
                }
            }
            break;
        }
        case AP_BP_REAL: {
            uint64_t bits = 0;
            memcpy(&bits, &n->v.d, sizeof(bits));
            if (enc_byte(&ec, 0x23u) != 0 || enc_be_var(&ec, bits, 8) != 0) return -1;
            break;
        }
        case AP_BP_DATA:
            if (enc_header_count(&ec, 0x04u, n->v.buf.len) != 0) return -1;
            if (enc_bytes(&ec, doc->arena + n->v.buf.off, n->v.buf.len) != 0) return -1;
            break;
        case AP_BP_STRING:
            if (enc_header_count(&ec, 0x05u, n->v.buf.len) != 0) return -1;
            if (enc_bytes(&ec, doc->arena + n->v.buf.off, n->v.buf.len) != 0) return -1;
            break;
        case AP_BP_ARRAY: {
            uint16_t j;
            if (enc_header_count(&ec, 0x0Au, n->v.col.count) != 0) return -1;
            for (j = 0; j < n->v.col.count; j++) {
                if (enc_be_var(&ec, doc->refs[n->v.col.start + j], ec.ref_size) != 0) return -1;
            }
            break;
        }
        case AP_BP_DICT: {
            uint16_t j;
            if (enc_header_count(&ec, 0x0Du, n->v.col.count) != 0) return -1;
            for (j = 0; j < n->v.col.count; j++) {
                if (enc_be_var(&ec, doc->refs[n->v.col.start + j * 2], ec.ref_size) != 0) return -1;
            }
            for (j = 0; j < n->v.col.count; j++) {
                if (enc_be_var(&ec, doc->refs[n->v.col.start + j * 2 + 1], ec.ref_size) != 0) return -1;
            }
            break;
        }
        }
    }

    ot_off = (uint32_t)ec.pos;
    max_off = ot_off;
    off_size = (max_off <= 0xFFu) ? 1 : ((max_off <= 0xFFFFu) ? 2 : 4);

    for (i = 0; i < num_obj; i++) {
        if (enc_be_var(&ec, offsets[i], off_size) != 0) return -1;
    }

    /* 32-byte trailer */
    {
        uint8_t tr[BP_TRAILER_LEN];
        memset(tr, 0, sizeof(tr));
        tr[6] = off_size;
        tr[7] = ec.ref_size;
        ap_write_be64(tr + 8, (uint64_t)num_obj);
        ap_write_be64(tr + 16, (uint64_t)doc->root);
        ap_write_be64(tr + 24, (uint64_t)ot_off);
        if (enc_bytes(&ec, tr, sizeof(tr)) != 0) return -1;
    }

    *out_len = ec.pos;
    return 0;
}
