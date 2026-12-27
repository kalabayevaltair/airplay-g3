/*
 * airplay-g3 unit test: AES-128-CTR, Monocypher, pair-verify, FairPlay SAP v3, key derivation.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "aes128_ctr.h"
#include "crypto.h"
#include "fairplay.h"
#include "util.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_aes128_fips197(void)
{
    /* FIPS-197 Appendix B test vector */
    const uint8_t key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t pt[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    const uint8_t expected[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    uint32_t rk[44];
    uint8_t out[16];

    ap_aes128_expand_key(rk, key);
    ap_aes128_encrypt_block(rk, pt, out);
    assert(memcmp(out, expected, 16) == 0);
    printf("  [OK] AES-128 FIPS-197 Appendix B\n");
}

static void test_aes128_ctr_nist(void)
{
    /* NIST SP 800-38A F.5.1 CTR-AES128 */
    const uint8_t key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t iv[16] = {
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
    };
    const uint8_t pt[64] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
        0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
        0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
    };
    const uint8_t expected[64] = {
        0x87,0x4d,0x61,0x91,0xb6,0x20,0xe3,0x26,0x1b,0xef,0x68,0x64,0x99,0x0d,0xb6,0xce,
        0x98,0x06,0xf6,0x6b,0x79,0x70,0xfd,0xff,0x86,0x17,0x18,0x7b,0xb9,0xff,0xfd,0xff,
        0x5a,0xe4,0xdf,0x3e,0xdb,0xd5,0xd3,0x5e,0x5b,0x4f,0x09,0x02,0x0d,0xb0,0x3e,0xab,
        0x1e,0x03,0x1d,0xda,0x2f,0xbe,0x03,0xd1,0x79,0x21,0x70,0xa0,0xf3,0x00,0x9c,0xee
    };
    ap_aes128_ctr_t ctx;
    uint8_t out[64];
    uint8_t chunked[64];
    size_t splits[] = { 1, 3, 12, 1, 15, 7, 25 };
    size_t pos = 0, i;

    ap_aes128_ctr_init(&ctx, key, iv);
    ap_aes128_ctr_crypt(&ctx, pt, out, 64);
    assert(memcmp(out, expected, 64) == 0);

    /* Decrypt in-place */
    ap_aes128_ctr_init(&ctx, key, iv);
    ap_aes128_ctr_crypt(&ctx, out, out, 64);
    assert(memcmp(out, pt, 64) == 0);

    /* Arbitrary multi-chunk streaming equivalence */
    ap_aes128_ctr_init(&ctx, key, iv);
    for (i = 0; i < sizeof(splits) / sizeof(splits[0]); i++) {
        ap_aes128_ctr_crypt(&ctx, pt + pos, chunked + pos, splits[i]);
        pos += splits[i];
    }
    assert(pos == 64);
    assert(memcmp(chunked, expected, 64) == 0);
    ap_aes128_ctr_clear(&ctx);
    printf("  [OK] AES-128-CTR NIST SP 800-38A + chunked streaming\n");
}

static void test_sha512(void)
{
    /* FIPS 180-4 SHA-512("abc") */
    const uint8_t expected[64] = {
        0xdd,0xaf,0x35,0xa1,0x93,0x61,0x7a,0xba,0xcc,0x41,0x73,0x49,0xae,0x20,0x41,0x31,
        0x12,0xe6,0xfa,0x4e,0x89,0xa9,0x7e,0xa2,0x0a,0x9e,0xee,0xe6,0x4b,0x55,0xd3,0x9a,
        0x21,0x92,0x99,0x2a,0x27,0x4f,0xc1,0xa8,0x36,0xba,0x3c,0x23,0xa3,0xfe,0xeb,0xbd,
        0x45,0x4d,0x44,0x23,0x64,0x3c,0xe8,0x0e,0x2a,0x9a,0xc9,0x4f,0xa5,0x4c,0xa4,0x9f
    };
    uint8_t digest[64];
    ap_sha512((const uint8_t *)"abc", 3, digest);
    assert(memcmp(digest, expected, 64) == 0);
    printf("  [OK] SHA-512(\"abc\") via Monocypher\n");
}

static void test_pair_verify_roundtrip(void)
{
    const uint8_t mac[6] = { 0x02, 0x44, 0x4A, 0x49, 0x47, 0x33 };
    ap_identity_t srv_id;
    ap_pairing_t srv_p;
    uint8_t srv_ed_pk[32];

    uint8_t cli_seed[32];
    uint8_t cli_ed_sk[64], cli_ed_pk[32];
    uint8_t cli_x_sk[32], cli_x_pk[32];
    uint8_t req1[68], res1[96], req2[68];
    uint8_t srv_x_pk[32], shared[32];
    uint8_t h_key[64], h_iv[64], key[16], iv[16];
    ap_aes128_ctr_t cli_ctr;
    uint8_t sig_msg[64], srv_sig[64], cli_sig[64];

    ap_identity_from_mac(&srv_id, mac);
    ap_pairing_init(&srv_p, &srv_id);
    ap_pairing_setup(&srv_p, srv_ed_pk);
    assert(memcmp(srv_ed_pk, srv_id.ed_pk, 32) == 0);

    /* Client keys */
    assert(ap_random_bytes(cli_seed, 32) == 0);
    crypto_ed25519_key_pair(cli_ed_sk, cli_ed_pk, cli_seed);
    assert(ap_random_bytes(cli_x_sk, 32) == 0);
    crypto_x25519_public_key(cli_x_pk, cli_x_sk);

    /* Step 1 */
    memset(req1, 0, sizeof(req1));
    req1[0] = 1;
    memcpy(req1 + 4, cli_x_pk, 32);
    memcpy(req1 + 36, cli_ed_pk, 32);
    assert(ap_pairing_verify_step1(&srv_p, req1, res1) == 0);

    memcpy(srv_x_pk, res1, 32);
    crypto_x25519(shared, cli_x_sk, srv_x_pk);
    assert(memcmp(shared, srv_p.ecdh_secret, 32) == 0);

    ap_sha512_2((const uint8_t *)"Pair-Verify-AES-Key", 19, shared, 32, h_key);
    ap_sha512_2((const uint8_t *)"Pair-Verify-AES-IV", 18, shared, 32, h_iv);
    memcpy(key, h_key, 16);
    memcpy(iv, h_iv, 16);

    ap_aes128_ctr_init(&cli_ctr, key, iv);
    ap_aes128_ctr_crypt(&cli_ctr, res1 + 32, srv_sig, 64);

    /* Verify server signature over srv_x_pk || cli_x_pk */
    memcpy(sig_msg, srv_x_pk, 32);
    memcpy(sig_msg + 32, cli_x_pk, 32);
    assert(crypto_ed25519_check(srv_sig, srv_ed_pk, sig_msg, 64) == 0);

    /* Step 2: tampered signature must fail */
    memcpy(sig_msg, cli_x_pk, 32);
    memcpy(sig_msg + 32, srv_x_pk, 32);
    crypto_ed25519_sign(cli_sig, cli_ed_sk, sig_msg, 64);
    cli_sig[0] ^= 0x55;
    memset(req2, 0, sizeof(req2));
    {
        ap_aes128_ctr_t bad_ctr = cli_ctr;
        ap_aes128_ctr_crypt(&bad_ctr, cli_sig, req2 + 4, 64);
        assert(ap_pairing_verify_step2(&srv_p, req2) != 0);
    }

    /* Reset and run valid Step 2 */
    assert(ap_pairing_verify_step1(&srv_p, req1, res1) == 0);
    memcpy(srv_x_pk, res1, 32);
    crypto_x25519(shared, cli_x_sk, srv_x_pk);
    ap_sha512_2((const uint8_t *)"Pair-Verify-AES-Key", 19, shared, 32, h_key);
    ap_sha512_2((const uint8_t *)"Pair-Verify-AES-IV", 18, shared, 32, h_iv);
    memcpy(key, h_key, 16);
    memcpy(iv, h_iv, 16);
    ap_aes128_ctr_init(&cli_ctr, key, iv);
    ap_aes128_ctr_crypt(&cli_ctr, res1 + 32, srv_sig, 64);

    memcpy(sig_msg, cli_x_pk, 32);
    memcpy(sig_msg + 32, srv_x_pk, 32);
    crypto_ed25519_sign(cli_sig, cli_ed_sk, sig_msg, 64);
    memset(req2, 0, sizeof(req2));
    ap_aes128_ctr_crypt(&cli_ctr, cli_sig, req2 + 4, 64);
    assert(ap_pairing_verify_step2(&srv_p, req2) == 0);
    assert(srv_p.verified);

    /* Key derivation smoke check */
    {
        uint8_t aeskey[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        uint8_t eaes[16], vk1[16], vi1[16], vk2[16], vi2[16];
        ap_derive_eaes_key(aeskey, shared, eaes);
        ap_derive_mirror_keys(eaes, 123456789012345ULL, vk1, vi1);
        ap_derive_mirror_keys(eaes, 123456789012345ULL, vk2, vi2);
        assert(memcmp(vk1, vk2, 16) == 0 && memcmp(vi1, vi2, 16) == 0);
        assert(memcmp(vk1, vi1, 16) != 0);
    }

    ap_pairing_clear(&srv_p);
    printf("  [OK] pair-setup + 2-step pair-verify (valid + tampered rejected) + key derivation\n");
}

static void test_fairplay_v3(void)
{
    ap_fairplay_t fp;
    uint8_t req16[16], res142[142];
    uint8_t req164[164], res32[32];
    uint8_t ekey[72], out1[16], out2[16];
    int mode;

    ap_fairplay_init(&fp);
    for (mode = 0; mode < 4; mode++) {
        memset(req16, 0, sizeof(req16));
        memcpy(req16, "FPLY", 4);
        req16[4] = 0x03;
        req16[14] = (uint8_t)mode;
        assert(ap_fairplay_setup(&fp, req16, res142) == 0);
        assert(memcmp(res142, "FPLY", 4) == 0);
        assert(res142[4] == 0x03 && res142[13] == (uint8_t)mode);
    }
    /* Invalid mode must fail */
    req16[14] = 4;
    assert(ap_fairplay_setup(&fp, req16, res142) != 0);

    /* Handshake + deterministic playfair_decrypt (exercises full white-box path under UBSan/ASan) */
    memset(req164, 0x3A, sizeof(req164));
    memcpy(req164, "FPLY", 4);
    req164[4] = 0x03;
    req164[12] = 0x01;
    assert(ap_fairplay_handshake(&fp, req164, res32) == 0);
    assert(memcmp(res32, "FPLY", 4) == 0);
    assert(memcmp(res32 + 12, req164 + 144, 20) == 0);

    memset(ekey, 0x5C, sizeof(ekey));
    assert(ap_fairplay_decrypt(&fp, ekey, out1) == 0);
    assert(ap_fairplay_decrypt(&fp, ekey, out2) == 0);
    assert(memcmp(out1, out2, 16) == 0);
    {
        const uint8_t golden[16] = {
            0xbc,0xf6,0x11,0xac,0xa0,0x9a,0xde,0xf5,
            0x20,0xfe,0x0e,0x3b,0x82,0x3f,0x48,0xe0
        };
        assert(memcmp(out1, golden, 16) == 0);
    }

    ap_fairplay_clear(&fp);
    printf("  [OK] FairPlay SAP v3 (modes 0..3 + handshake + playfair_decrypt)\n");
}

int main(void)
{
    printf("test_crypto:\n");
    test_aes128_fips197();
    test_aes128_ctr_nist();
    test_sha512();
    test_pair_verify_roundtrip();
    test_fairplay_v3();
    printf("test_crypto PASSED\n");
    return 0;
}
