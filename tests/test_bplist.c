/*
 * airplay-g3 unit test: fixed-arena bplist00 encoder/decoder + python plistlib interop.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "bplist.h"
#include "airplay_g3.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_roundtrip_all_types(void)
{
    ap_bp_doc_t doc, parsed;
    ap_bp_dict_builder_t root, sub;
    uint8_t blob[20] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19};
    uint8_t buf[2048];
    size_t blen = 0;
    int arr_items[3];

    ap_bp_init(&doc);
    ap_bp_db_init(&root);

    ap_bp_db_set(&doc, &root, "flag_true", ap_bp_new_bool(&doc, true));
    ap_bp_db_set(&doc, &root, "flag_false", ap_bp_new_bool(&doc, false));
    ap_bp_db_set(&doc, &root, "u8", ap_bp_new_uint(&doc, 42));
    ap_bp_db_set(&doc, &root, "u64_hi", ap_bp_new_uint(&doc, 0x8000000000001234ULL));
    ap_bp_db_set(&doc, &root, "rate", ap_bp_new_real(&doc, 1.0 / 60.0));
    ap_bp_db_set(&doc, &root, "name", ap_bp_new_string(&doc, AP_DEFAULT_NAME));
    ap_bp_db_set(&doc, &root, "ekey", ap_bp_new_data(&doc, blob, sizeof(blob)));

    arr_items[0] = ap_bp_new_uint(&doc, 110);
    ap_bp_db_init(&sub);
    ap_bp_db_set(&doc, &sub, "streamConnectionID", ap_bp_new_uint(&doc, 0xFEDCBA9876543210ULL));
    arr_items[1] = ap_bp_db_finish(&doc, &sub);
    arr_items[2] = ap_bp_new_string(&doc, "h264");
    ap_bp_db_set(&doc, &root, "streams", ap_bp_new_array(&doc, arr_items, 3));

    doc.root = ap_bp_db_finish(&doc, &root);
    assert(doc.root >= 0);
    assert(ap_bp_encode(&doc, buf, sizeof(buf), &blen) == 0);
    assert(blen > 40 && memcmp(buf, "bplist00", 8) == 0);

    /* Parse back */
    assert(ap_bp_parse(&parsed, buf, blen) == 0);
    {
        bool b = false;
        uint64_t u = 0;
        double d = 0.0;
        const char *s = NULL;
        size_t sl = 0;
        const uint8_t *dp = NULL;
        size_t dl = 0;
        int arr, dsub;

        assert(ap_bp_get_bool(&parsed, ap_bp_dict_get(&parsed, parsed.root, "flag_true"), &b) == 0 && b == true);
        assert(ap_bp_get_bool(&parsed, ap_bp_dict_get(&parsed, parsed.root, "flag_false"), &b) == 0 && b == false);
        assert(ap_bp_get_uint(&parsed, ap_bp_dict_get(&parsed, parsed.root, "u8"), &u) == 0 && u == 42);
        assert(ap_bp_get_uint(&parsed, ap_bp_dict_get(&parsed, parsed.root, "u64_hi"), &u) == 0 && u == 0x8000000000001234ULL);
        assert(ap_bp_get_real(&parsed, ap_bp_dict_get(&parsed, parsed.root, "rate"), &d) == 0 && fabs(d - (1.0 / 60.0)) < 1e-12);
        assert(ap_bp_get_string(&parsed, ap_bp_dict_get(&parsed, parsed.root, "name"), &s, &sl) == 0);
        assert(sl == strlen(AP_DEFAULT_NAME) && memcmp(s, AP_DEFAULT_NAME, sl) == 0);
        assert(ap_bp_get_data(&parsed, ap_bp_dict_get(&parsed, parsed.root, "ekey"), &dp, &dl) == 0);
        assert(dl == sizeof(blob) && memcmp(dp, blob, sizeof(blob)) == 0);

        arr = ap_bp_dict_get(&parsed, parsed.root, "streams");
        assert(ap_bp_array_len(&parsed, arr) == 3);
        dsub = ap_bp_array_get(&parsed, arr, 1);
        assert(ap_bp_get_uint(&parsed, ap_bp_dict_get(&parsed, dsub, "streamConnectionID"), &u) == 0);
        assert(u == 0xFEDCBA9876543210ULL);
    }
    printf("  [OK] round-trip encode/decode including 16-byte uint64 (%zu bytes)\n", blen);

    /* Interop check with Python stdlib plistlib */
    {
        const char *tmp = "build/test_info.bplist";
        FILE *fp = fopen(tmp, "wb");
        int rc;
        assert(fp != NULL);
        assert(fwrite(buf, 1, blen, fp) == blen);
        fclose(fp);
        rc = system("python3 -c \"import plistlib; d=plistlib.loads(open('build/test_info.bplist','rb').read()); "
                    "assert d['name']=='DJI Goggles 3'; assert d['u8']==42; assert d['flag_true'] is True; "
                    "assert d['streams'][0]==110; assert len(d['ekey'])==20\"");
        assert(rc == 0);
        remove(tmp);
    }
    printf("  [OK] Python plistlib interoperability check\n");
}

static void test_malformed_inputs(void)
{
    ap_bp_doc_t doc;
    const uint8_t bad1[] = "bplist00";
    const uint8_t bad2[48] = "not_a_bplist_header_at_all_12345678901234567890";
    uint8_t trunc[64];
    ap_bp_doc_t src;
    size_t slen = 0;

    assert(ap_bp_parse(&doc, NULL, 0) != 0);
    assert(ap_bp_parse(&doc, bad1, sizeof(bad1) - 1) != 0);
    assert(ap_bp_parse(&doc, bad2, sizeof(bad2)) != 0);

    ap_bp_init(&src);
    src.root = ap_bp_new_string(&src, "hello world");
    assert(ap_bp_encode(&src, trunc, sizeof(trunc), &slen) == 0);
    assert(ap_bp_parse(&doc, trunc, slen - 1) != 0);
    assert(ap_bp_parse(&doc, trunc, 12) != 0);
    /* Corrupt trailer offset_int_size */
    trunc[slen - 32 + 6] = 0;
    assert(ap_bp_parse(&doc, trunc, slen) != 0);
    printf("  [OK] malformed/truncated bplist rejection\n");
}

int main(void)
{
    printf("test_bplist:\n");
    test_roundtrip_all_types();
    test_malformed_inputs();
    printf("test_bplist PASSED\n");
    return 0;
}
