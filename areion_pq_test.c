/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L /* NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) */
#endif

#include "areion_pq.h"
#include "areion_pq_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * SUPERCOP (eBACS) & PQClean C99 Wrapper Includes (Macro-Aliased for Testing)
 * ========================================================================= */

#define crypto_sign_seed_keypair supercop_faest128s_seed_keypair
#define crypto_sign_keypair      supercop_faest128s_keypair
#define crypto_sign_signature    supercop_faest128s_signature
#define crypto_sign_verify       supercop_faest128s_verify
#define crypto_sign              supercop_faest128s_sign
#define crypto_sign_open         supercop_faest128s_open
#include "supercop/crypto_sign/faest_areion128s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_faest128f_seed_keypair
#define crypto_sign_keypair      supercop_faest128f_keypair
#define crypto_sign_signature    supercop_faest128f_signature
#define crypto_sign_verify       supercop_faest128f_verify
#define crypto_sign              supercop_faest128f_sign
#define crypto_sign_open         supercop_faest128f_open
#include "supercop/crypto_sign/faest_areion128f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_faest256s_seed_keypair
#define crypto_sign_keypair      supercop_faest256s_keypair
#define crypto_sign_signature    supercop_faest256s_signature
#define crypto_sign_verify       supercop_faest256s_verify
#define crypto_sign              supercop_faest256s_sign
#define crypto_sign_open         supercop_faest256s_open
#include "supercop/crypto_sign/faest_areion256s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_faest256f_seed_keypair
#define crypto_sign_keypair      supercop_faest256f_keypair
#define crypto_sign_signature    supercop_faest256f_signature
#define crypto_sign_verify       supercop_faest256f_verify
#define crypto_sign              supercop_faest256f_sign
#define crypto_sign_open         supercop_faest256f_open
#include "supercop/crypto_sign/faest_areion256f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_faest_em2_256s_seed_keypair
#define crypto_sign_keypair      supercop_faest_em2_256s_keypair
#define crypto_sign_signature    supercop_faest_em2_256s_signature
#define crypto_sign_verify       supercop_faest_em2_256s_verify
#define crypto_sign              supercop_faest_em2_256s_sign
#define crypto_sign_open         supercop_faest_em2_256s_open
#include "supercop/crypto_sign/faest_areion_em2_256s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_faest_em2_256f_seed_keypair
#define crypto_sign_keypair      supercop_faest_em2_256f_keypair
#define crypto_sign_signature    supercop_faest_em2_256f_signature
#define crypto_sign_verify       supercop_faest_em2_256f_verify
#define crypto_sign              supercop_faest_em2_256f_sign
#define crypto_sign_open         supercop_faest_em2_256f_open
#include "supercop/crypto_sign/faest_areion_em2_256f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_slhdsa128f_seed_keypair
#define crypto_sign_keypair      supercop_slhdsa128f_keypair
#define crypto_sign_signature    supercop_slhdsa128f_signature
#define crypto_sign_verify       supercop_slhdsa128f_verify
#define crypto_sign              supercop_slhdsa128f_sign
#define crypto_sign_open         supercop_slhdsa128f_open
#include "supercop/crypto_sign/slh_dsa_areion128f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_slhdsa128s_seed_keypair
#define crypto_sign_keypair      supercop_slhdsa128s_keypair
#define crypto_sign_signature    supercop_slhdsa128s_signature
#define crypto_sign_verify       supercop_slhdsa128s_verify
#define crypto_sign              supercop_slhdsa128s_sign
#define crypto_sign_open         supercop_slhdsa128s_open
#include "supercop/crypto_sign/slh_dsa_areion128s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_slhdsa256f_seed_keypair
#define crypto_sign_keypair      supercop_slhdsa256f_keypair
#define crypto_sign_signature    supercop_slhdsa256f_signature
#define crypto_sign_verify       supercop_slhdsa256f_verify
#define crypto_sign              supercop_slhdsa256f_sign
#define crypto_sign_open         supercop_slhdsa256f_open
#include "supercop/crypto_sign/slh_dsa_areion256f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_slhdsa256s_seed_keypair
#define crypto_sign_keypair      supercop_slhdsa256s_keypair
#define crypto_sign_signature    supercop_slhdsa256s_signature
#define crypto_sign_verify       supercop_slhdsa256s_verify
#define crypto_sign              supercop_slhdsa256s_sign
#define crypto_sign_open         supercop_slhdsa256s_open
#include "supercop/crypto_sign/slh_dsa_areion256s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_aead_encrypt supercop_tem2_siv512_encrypt
#define crypto_aead_decrypt supercop_tem2_siv512_decrypt
#include "supercop/crypto_aead/areion_tem2_siv512/ref/encrypt.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_aead_encrypt
#undef crypto_aead_decrypt
#undef CRYPTO_KEYBYTES
#undef CRYPTO_NSECBYTES
#undef CRYPTO_NPUBBYTES
#undef CRYPTO_ABYTES
#undef CRYPTO_NOOVERLAP
#undef CRYPTO_VERSION

#include "pqclean/crypto_sign/faest-areion-128f/clean/sign.c" /* NOLINT(bugprone-suspicious-include) */
#include "pqclean/crypto_sign/faest-areion-256f/clean/sign.c" /* NOLINT(bugprone-suspicious-include) */
#include "pqclean/crypto_sign/slh-dsa-areion-128f/clean/sign.c" /* NOLINT(bugprone-suspicious-include) */
#include "pqclean/crypto_sign/slh-dsa-areion-256f/clean/sign.c" /* NOLINT(bugprone-suspicious-include) */

#define crypto_sign_seed_keypair supercop_faest_asura128s_seed_keypair
#define crypto_sign_keypair      supercop_faest_asura128s_keypair
#define crypto_sign_signature    supercop_faest_asura128s_signature
#define crypto_sign_verify       supercop_faest_asura128s_verify
#define crypto_sign              supercop_faest_asura128s_sign
#define crypto_sign_open         supercop_faest_asura128s_open
#include "supercop/crypto_sign/faest_asura128s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_faest_asura128f_seed_keypair
#define crypto_sign_keypair      supercop_faest_asura128f_keypair
#define crypto_sign_signature    supercop_faest_asura128f_signature
#define crypto_sign_verify       supercop_faest_asura128f_verify
#define crypto_sign              supercop_faest_asura128f_sign
#define crypto_sign_open         supercop_faest_asura128f_open
#include "supercop/crypto_sign/faest_asura128f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_faest_asura256s_seed_keypair
#define crypto_sign_keypair      supercop_faest_asura256s_keypair
#define crypto_sign_signature    supercop_faest_asura256s_signature
#define crypto_sign_verify       supercop_faest_asura256s_verify
#define crypto_sign              supercop_faest_asura256s_sign
#define crypto_sign_open         supercop_faest_asura256s_open
#include "supercop/crypto_sign/faest_asura256s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_faest_asura256f_seed_keypair
#define crypto_sign_keypair      supercop_faest_asura256f_keypair
#define crypto_sign_signature    supercop_faest_asura256f_signature
#define crypto_sign_verify       supercop_faest_asura256f_verify
#define crypto_sign              supercop_faest_asura256f_sign
#define crypto_sign_open         supercop_faest_asura256f_open
#include "supercop/crypto_sign/faest_asura256f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_slhdsa_asura128f_seed_keypair
#define crypto_sign_keypair      supercop_slhdsa_asura128f_keypair
#define crypto_sign_signature    supercop_slhdsa_asura128f_signature
#define crypto_sign_verify       supercop_slhdsa_asura128f_verify
#define crypto_sign              supercop_slhdsa_asura128f_sign
#define crypto_sign_open         supercop_slhdsa_asura128f_open
#include "supercop/crypto_sign/slh_dsa_asura128f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_slhdsa_asura128s_seed_keypair
#define crypto_sign_keypair      supercop_slhdsa_asura128s_keypair
#define crypto_sign_signature    supercop_slhdsa_asura128s_signature
#define crypto_sign_verify       supercop_slhdsa_asura128s_verify
#define crypto_sign              supercop_slhdsa_asura128s_sign
#define crypto_sign_open         supercop_slhdsa_asura128s_open
#include "supercop/crypto_sign/slh_dsa_asura128s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_slhdsa_asura256f_seed_keypair
#define crypto_sign_keypair      supercop_slhdsa_asura256f_keypair
#define crypto_sign_signature    supercop_slhdsa_asura256f_signature
#define crypto_sign_verify       supercop_slhdsa_asura256f_verify
#define crypto_sign              supercop_slhdsa_asura256f_sign
#define crypto_sign_open         supercop_slhdsa_asura256f_open
#include "supercop/crypto_sign/slh_dsa_asura256f/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_sign_seed_keypair supercop_slhdsa_asura256s_seed_keypair
#define crypto_sign_keypair      supercop_slhdsa_asura256s_keypair
#define crypto_sign_signature    supercop_slhdsa_asura256s_signature
#define crypto_sign_verify       supercop_slhdsa_asura256s_verify
#define crypto_sign              supercop_slhdsa_asura256s_sign
#define crypto_sign_open         supercop_slhdsa_asura256s_open
#include "supercop/crypto_sign/slh_dsa_asura256s/ref/sign.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_sign_seed_keypair
#undef crypto_sign_keypair
#undef crypto_sign_signature
#undef crypto_sign_verify
#undef crypto_sign
#undef crypto_sign_open
#undef CRYPTO_SECRETKEYBYTES
#undef CRYPTO_PUBLICKEYBYTES
#undef CRYPTO_BYTES
#undef CRYPTO_SEEDBYTES
#undef CRYPTO_VERSION

#define crypto_aead_encrypt supercop_asura_siv256_encrypt
#define crypto_aead_decrypt supercop_asura_siv256_decrypt
#include "supercop/crypto_aead/asura_siv256/ref/encrypt.c" /* NOLINT(bugprone-suspicious-include) */
#undef crypto_aead_encrypt
#undef crypto_aead_decrypt
#undef CRYPTO_KEYBYTES
#undef CRYPTO_NSECBYTES
#undef CRYPTO_NPUBBYTES
#undef CRYPTO_ABYTES
#undef CRYPTO_NOOVERLAP
#undef CRYPTO_VERSION

#include "pqclean/crypto_sign/faest-asura-128f/clean/sign.c" /* NOLINT(bugprone-suspicious-include) */
#include "pqclean/crypto_sign/faest-asura-256f/clean/sign.c" /* NOLINT(bugprone-suspicious-include) */
#include "pqclean/crypto_sign/slh-dsa-asura-128f/clean/sign.c" /* NOLINT(bugprone-suspicious-include) */
#include "pqclean/crypto_sign/slh-dsa-asura-256f/clean/sign.c" /* NOLINT(bugprone-suspicious-include) */

#if defined(_REENTRANT) || defined(AREION_PQ_TEST_PTHREAD)
#define AREION_PQ_HAS_PTHREAD_TEST 1
#include <limits.h>
#include <pthread.h>
#else
#define AREION_PQ_HAS_PTHREAD_TEST 0
#endif

static int g_failures = 0;
static int g_full_mode = 0;
static volatile uint8_t g_bench_sink = 0;

static void check_true(const char *label, int cond) {
    if (!cond) {
        (void)fprintf(stderr, "FAIL [%s]: condition was false\n", label);
        g_failures++;
    }
}

static void check_bytes_eq(const char *label, const uint8_t *got, const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
        size_t i;
        size_t show = (len < 64U) ? len : 64U;
        (void)fprintf(stderr, "FAIL [%s]:\n  got : ", label);
        for (i = 0U; i < show; i++) {
            (void)fprintf(stderr, "%02x", got[i]);
        }
        (void)fprintf(stderr, "\n  want: ");
        for (i = 0U; i < show; i++) {
            (void)fprintf(stderr, "%02x", want[i]);
        }
        (void)fprintf(stderr, "\n");
        g_failures++;
    }
}

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed) {
    size_t i;
    for (i = 0U; i < len; i++) {
        buf[i] = (uint8_t)((i * 37U + (size_t)seed * 13U + 0x5aU) & 0xFFU);
    }
}

/* =========================================================================
 * 1. Finite Field & Witness Algebraic Property Tests
 * ========================================================================= */

static void test_finite_fields_and_witnesses(void) {
    uint32_t a, b, c;
    uint8_t zero16[16], one16[16], x16[16], y16[16], z16[16];
    uint8_t t1_16[16], t2_16[16], t3_16[16];
    uint8_t poly_a[4][16], poly_b[4][16], chi16[16], mac_got[16], mac_want[16];
    uint8_t f256_a[32], f256_b[32], f256_c[32], f256_ab[32], f256_ba[32], f256_lhs[32], f256_rhs[32];
    uint8_t ortho_t[32], ortho_a[32], ortho_b[32], ortho_ab[32], ortho_ta[32], ortho_tb[32], ortho_tab[32];
    uint8_t m32[32], k1_32[32], k2_32[32], c32[32], c_ref[32], k64[64];
    uint8_t w288[288], w576[576];
    size_t i;

    /* 1a. Exhaustive GF(2^8) field & QuickSilver S-box gate checks */
    for (a = 0U; a < 256U; a++) {
        uint8_t ua = (uint8_t)a;
        uint8_t sq = areion_pq_gf256_sq(ua);
        uint8_t mul_aa = areion_pq_gf256_mul(ua, ua);
        uint8_t inv = areion_pq_gf256_inv(ua);
        uint8_t sbox = areion_pq_gf256_affine(inv);
        uint8_t y = areion_pq_gf256_affine_inv(sbox);
        uint8_t c1 = (uint8_t)(areion_pq_gf256_mul(sq, y) ^ ua);
        uint8_t c2 = (uint8_t)(areion_pq_gf256_mul(areion_pq_gf256_sq(y), ua) ^ y);

        check_true("GF256Sq == GF256Mul(a,a)", sq == mul_aa);
        check_true("GF256Mul(a,0) == 0", areion_pq_gf256_mul(ua, 0U) == 0U);
        check_true("GF256Mul(a,1) == a", areion_pq_gf256_mul(ua, 1U) == ua);
        if (ua == 0U) {
            check_true("GF256Inv(0) == 0", inv == 0U);
        } else {
            check_true("GF256Mul(a, GF256Inv(a)) == 1", areion_pq_gf256_mul(ua, inv) == 1U);
        }
        check_true("GF256Affine(GF256Inv(a)) == AES_SBOX[a]", sbox == areion_pq_aes_sbox[a]);
        check_true("GF256AffineInv(GF256Affine(a)) == a", areion_pq_gf256_affine_inv(areion_pq_gf256_affine(ua)) == ua);
        check_true("GF256Affine(GF256AffineInv(a)) == a", areion_pq_gf256_affine(areion_pq_gf256_affine_inv(ua)) == ua);
        check_true("QuickSilver C1 == 0 && C2 == 0", c1 == 0U && c2 == 0U);

        /* Soundness: any wrong S-box output s' != sbox must violate C1 or C2 */
        for (b = 0U; b < 256U; b++) {
            uint8_t sb = (uint8_t)b;
            uint8_t yb = areion_pq_gf256_affine_inv(sb);
            uint8_t bad_c1 = (uint8_t)(areion_pq_gf256_mul(sq, yb) ^ ua);
            uint8_t bad_c2 = (uint8_t)(areion_pq_gf256_mul(areion_pq_gf256_sq(yb), ua) ^ yb);
            if (sb != sbox) {
                check_true("QuickSilver S-box gate soundness", (bad_c1 | bad_c2) != 0U);
            }
            check_true("GF256Mul commutativity", areion_pq_gf256_mul(ua, sb) == areion_pq_gf256_mul(sb, ua));
            check_true("GF256Sq linearity", areion_pq_gf256_sq((uint8_t)(ua ^ sb)) == (uint8_t)(sq ^ areion_pq_gf256_sq(sb)));
        }
    }

    for (a = 1U; a < 256U; a += 17U) {
        for (b = 2U; b < 256U; b += 29U) {
            for (c = 3U; c < 256U; c += 37U) {
                uint8_t ua = (uint8_t)a, ub = (uint8_t)b, uc = (uint8_t)c;
                uint8_t lhs_assoc = areion_pq_gf256_mul(areion_pq_gf256_mul(ua, ub), uc);
                uint8_t rhs_assoc = areion_pq_gf256_mul(ua, areion_pq_gf256_mul(ub, uc));
                uint8_t lhs_dist = areion_pq_gf256_mul(ua, (uint8_t)(ub ^ uc));
                uint8_t rhs_dist = (uint8_t)(areion_pq_gf256_mul(ua, ub) ^ areion_pq_gf256_mul(ua, uc));
                check_true("GF256Mul associativity", lhs_assoc == rhs_assoc);
                check_true("GF256Mul distributivity", lhs_dist == rhs_dist);
            }
        }
    }

    /* 1b. GF(2^128) field axioms & GF128PolyMAC */
    memset(zero16, 0, 16U);
    memset(one16, 0, 16U);
    one16[0] = 1U;
    fill_pattern(x16, 16U, 0x11U);
    fill_pattern(y16, 16U, 0x22U);
    fill_pattern(z16, 16U, 0x33U);

    areion_pq_gf128_mul(t1_16, x16, zero16);
    check_bytes_eq("GF128Mul(x, 0) == 0", t1_16, zero16, 16U);
    areion_pq_gf128_mul(t1_16, x16, one16);
    check_bytes_eq("GF128Mul(x, 1) == x", t1_16, x16, 16U);

    areion_pq_gf128_mul(t1_16, x16, y16);
    areion_pq_gf128_mul(t2_16, y16, x16);
    check_bytes_eq("GF128Mul commutativity", t1_16, t2_16, 16U);
    areion_pq_gf128_mul_core(t3_16, x16, y16);
    check_bytes_eq("GF128Mul == GF128MulCore", t1_16, t3_16, 16U);

    areion_pq_gf128_mul(t2_16, t1_16, z16);
    areion_pq_gf128_mul(t3_16, y16, z16);
    areion_pq_gf128_mul(t1_16, x16, t3_16);
    check_bytes_eq("GF128Mul associativity", t2_16, t1_16, 16U);

    for (i = 0U; i < 16U; i++) {
        t3_16[i] = (uint8_t)(y16[i] ^ z16[i]);
    }
    areion_pq_gf128_mul(t1_16, x16, t3_16);
    areion_pq_gf128_mul(t2_16, x16, y16);
    areion_pq_gf128_mul(t3_16, x16, z16);
    for (i = 0U; i < 16U; i++) {
        t2_16[i] ^= t3_16[i];
    }
    check_bytes_eq("GF128Mul distributivity", t1_16, t2_16, 16U);

    /* GF128PolyMAC verification */
    for (i = 0U; i < 4U; i++) {
        fill_pattern(poly_a[i], 16U, (uint8_t)(0x40U + i));
        fill_pattern(poly_b[i], 16U, (uint8_t)(0x50U + i));
    }
    fill_pattern(chi16, 16U, 0x60U);
    areion_pq_gf128_polymac(mac_got, &poly_a[0][0], &poly_b[0][0], 4U, chi16);
    memset(mac_want, 0, 16U);
    for (i = 0U; i < 4U; i++) {
        size_t j;
        areion_pq_gf128_mul(mac_want, mac_want, chi16);
        areion_pq_gf128_mul(t1_16, poly_a[i], poly_b[i]);
        for (j = 0U; j < 16U; j++) {
            mac_want[j] ^= t1_16[j];
        }
    }
    check_bytes_eq("GF128PolyMAC Horner equivalence", mac_got, mac_want, 16U);
    areion_pq_gf128_polymac(mac_got, NULL, NULL, 0U, chi16);
    check_bytes_eq("GF128PolyMAC count=0 zero tag", mac_got, zero16, 16U);
    areion_pq_dispatch_gf128_polymac(mac_got, NULL, NULL, 0U, chi16);
    check_bytes_eq("dispatch_gf128_polymac count=0 no-op", mac_got, zero16, 16U);

    /* 1c. GF(2^256) extension field & Orthomorphisms */
    fill_pattern(f256_a, 32U, 0x61U);
    fill_pattern(f256_b, 32U, 0x62U);
    fill_pattern(f256_c, 32U, 0x63U);
    areion_pq_gf256_field_mul(f256_ab, f256_a, f256_b);
    areion_pq_gf256_field_mul(f256_ba, f256_b, f256_a);
    check_bytes_eq("GF256FieldMul commutativity", f256_ab, f256_ba, 32U);
    for (i = 0U; i < 32U; i++) {
        f256_ba[i] = (uint8_t)(f256_b[i] ^ f256_c[i]);
    }
    areion_pq_gf256_field_mul(f256_lhs, f256_a, f256_ba);
    areion_pq_gf256_field_mul(f256_rhs, f256_a, f256_c);
    for (i = 0U; i < 32U; i++) {
        f256_rhs[i] ^= f256_ab[i];
    }
    check_bytes_eq("GF256FieldMul distributivity", f256_lhs, f256_rhs, 32U);

    fill_pattern(ortho_t, 32U, 0x64U);
    ortho_t[0] |= 0x02U;
    ortho_t[16] |= 0x02U;
    fill_pattern(ortho_a, 32U, 0x65U);
    fill_pattern(ortho_b, 32U, 0x66U);
    for (i = 0U; i < 32U; i++) {
        ortho_ab[i] = (uint8_t)(ortho_a[i] ^ ortho_b[i]);
    }
    areion_pq_mul_ortho256(ortho_ta, ortho_t, ortho_a);
    areion_pq_mul_ortho256(ortho_tb, ortho_t, ortho_b);
    areion_pq_mul_ortho256(ortho_tab, ortho_t, ortho_ab);
    for (i = 0U; i < 32U; i++) {
        ortho_ta[i] ^= ortho_tb[i];
    }
    check_bytes_eq("MulOrtho256 GF(2)-linearity", ortho_tab, ortho_ta, 32U);

    areion_pq_ortho_sigma256(ortho_ta, ortho_a);
    areion_pq_ortho_sigma256(ortho_tb, ortho_b);
    areion_pq_ortho_sigma256(ortho_tab, ortho_ab);
    for (i = 0U; i < 32U; i++) {
        ortho_ta[i] ^= ortho_tb[i];
    }
    check_bytes_eq("OrthoSigma256 GF(2)-linearity", ortho_tab, ortho_ta, 32U);

    /* 1d. 288-S-box (P1 & P2) and 576-S-box (EM2) Witness Completeness & Soundness */
    fill_pattern(m32, 32U, 0x70U);
    fill_pattern(k1_32, 32U, 0x71U);
    fill_pattern(k2_32, 32U, 0x72U);
    memcpy(&k64[0], k1_32, 32U);
    memcpy(&k64[32], k2_32, 32U);

    areion_em_encrypt256(c_ref, k64, m32);
    areion_pq_extract_witness256(c32, w288, m32, k1_32, k2_32);
    check_bytes_eq("ExtractWitness256 C == EMEncrypt256", c32, c_ref, 32U);
    check_true("VerifyWitness256 valid", areion_pq_verify_witness256(m32, c32, k1_32, k2_32, w288) == 1);

    for (i = 0U; i < 288U; i += 9U) {
        w288[i] ^= 0x01U;
        check_true("VerifyWitness256 rejects tampered w", areion_pq_verify_witness256(m32, c32, k1_32, k2_32, w288) == 0);
        w288[i] ^= 0x01U;
    }
    c32[15] ^= 0x80U;
    check_true("VerifyWitness256 rejects tampered c", areion_pq_verify_witness256(m32, c32, k1_32, k2_32, w288) == 0);
    c32[15] ^= 0x80U;

    areion_pq_extract_witness256_p2(c32, w288, m32, k1_32, k2_32);
    check_true("VerifyWitness256P2 valid", areion_pq_verify_witness256_p2(m32, c32, k1_32, k2_32, w288) == 1);
    w288[143] ^= 0x04U;
    check_true("VerifyWitness256P2 rejects tampered w", areion_pq_verify_witness256_p2(m32, c32, k1_32, k2_32, w288) == 0);

    areion_em2_encrypt256(c_ref, k64, m32);
    areion_pq_extract_witness_em2_256(c32, w576, m32, k1_32, k2_32);
    check_bytes_eq("ExtractWitnessEM2_256 C == EM2Encrypt256", c32, c_ref, 32U);
    check_true("VerifyWitnessEM2_256 valid", areion_pq_verify_witness_em2_256(m32, c32, k1_32, k2_32, w576) == 1);
    for (i = 0U; i < 576U; i += 19U) {
        w576[i] ^= 0x02U;
        check_true("VerifyWitnessEM2_256 rejects tampered w", areion_pq_verify_witness_em2_256(m32, c32, k1_32, k2_32, w576) == 0);
        w576[i] ^= 0x02U;
    }

    /* 1e. 384-S-box ASURA-256 Witness Completeness & Soundness */
    {
        uint8_t tweak16[16], w352[352], c_purec[32], w_purec[352];
        fill_pattern(m32, 32U, 0x73U);
        fill_pattern(k1_32, 32U, 0x74U);
        fill_pattern(tweak16, 16U, 0x75U);

        areion_asura_encrypt_otf(c_ref, m32, k1_32, tweak16);
        areion_pq_extract_witness_asura256(c32, w352, m32, k1_32, tweak16);
        areion_pq_extract_witness_asura256_purec(c_purec, w_purec, m32, k1_32, tweak16);
        check_bytes_eq("ExtractWitnessAsura256 C == AsuraEncryptOTF", c32, c_ref, 32U);
        check_bytes_eq("ExtractWitnessAsura256 C == purec", c32, c_purec, 32U);
        check_bytes_eq("ExtractWitnessAsura256 W == purec", w352, w_purec, 352U);
        check_true("VerifyWitnessAsura256 valid",
                   areion_pq_verify_witness_asura256(m32, c32, k1_32, tweak16, w352) == 1);
        check_true("VerifyWitnessAsura256_purec valid",
                   areion_pq_verify_witness_asura256_purec(m32, c32, k1_32, tweak16, w352) == 1);

        for (i = 0U; i < 352U; i += 11U) {
            w352[i] ^= 0x01U;
            check_true("VerifyWitnessAsura256 rejects tampered w",
                       areion_pq_verify_witness_asura256(m32, c32, k1_32, tweak16, w352) == 0);
            check_true("VerifyWitnessAsura256_purec rejects tampered w",
                       areion_pq_verify_witness_asura256_purec(m32, c32, k1_32, tweak16, w352) == 0);
            w352[i] ^= 0x01U;
        }
        c32[5] ^= 0x08U;
        check_true("VerifyWitnessAsura256 rejects tampered c[5]",
                   areion_pq_verify_witness_asura256(m32, c32, k1_32, tweak16, w352) == 0);
        check_true("VerifyWitnessAsura256_purec rejects tampered c[5]",
                   areion_pq_verify_witness_asura256_purec(m32, c32, k1_32, tweak16, w352) == 0);
        c32[5] ^= 0x08U;

        c32[23] ^= 0x40U;
        check_true("VerifyWitnessAsura256 rejects tampered c[23]",
                   areion_pq_verify_witness_asura256(m32, c32, k1_32, tweak16, w352) == 0);
        check_true("VerifyWitnessAsura256_purec rejects tampered c[23]",
                   areion_pq_verify_witness_asura256_purec(m32, c32, k1_32, tweak16, w352) == 0);
        c32[23] ^= 0x40U;

        m32[11] ^= 0x02U;
        check_true("VerifyWitnessAsura256 rejects tampered m",
                   areion_pq_verify_witness_asura256(m32, c32, k1_32, tweak16, w352) == 0);
        m32[11] ^= 0x02U;

        k1_32[27] ^= 0x10U;
        check_true("VerifyWitnessAsura256 rejects tampered key",
                   areion_pq_verify_witness_asura256(m32, c32, k1_32, tweak16, w352) == 0);
        k1_32[27] ^= 0x10U;

        tweak16[9] ^= 0x20U;
        check_true("VerifyWitnessAsura256 rejects tampered tweak",
                   areion_pq_verify_witness_asura256(m32, c32, k1_32, tweak16, w352) == 0);
    }
}

static void gf128_inv_via_fermat(uint8_t out[16], const uint8_t a[16]) {
    uint8_t sq[16], acc[16];
    size_t k;
    memcpy(sq, a, 16U);
    memset(acc, 0, 16U);
    acc[0] = 1U;
    for (k = 1U; k < 128U; k++) {
        areion_pq_gf128_mul(sq, sq, sq);
        areion_pq_gf128_mul(acc, acc, sq);
    }
    memcpy(out, acc, 16U);
}

static void gf256_inv_via_fermat(uint8_t out[32], const uint8_t a[32]) {
    uint8_t sq[32], acc[32];
    size_t k;
    memcpy(sq, a, 32U);
    memset(acc, 0, 32U);
    acc[0] = 1U;
    for (k = 1U; k < 256U; k++) {
        areion_pq_gf256_field_mul(sq, sq, sq);
        areion_pq_gf256_field_mul(acc, acc, sq);
    }
    memcpy(out, acc, 32U);
}

static void test_gf256_field_irreducibility(void) {
    /*
     * Algebraic irreducibility and full invertibility of
     * GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127) across every dispatch tier.
     * Includes z = (a0, 1) with a0 = 0xe5da5595ee970b88929959ae766bf512
     * (little-endian polynomial encoding, satisfying Tr(a0^2 ^ a0) = 0 in GF(2^128)).
     */
    static const uint8_t alpha128[16] = {
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U
    };
    static const uint8_t special_a0_le[16] = {
        0x12U, 0xF5U, 0x6BU, 0x76U, 0xAEU, 0x59U, 0x99U, 0x92U,
        0x88U, 0x0BU, 0x97U, 0xEEU, 0x95U, 0x55U, 0xDAU, 0xE5U
    };
    static const uint8_t special_a0_be[16] = {
        0xE5U, 0xDAU, 0x55U, 0x95U, 0xEEU, 0x97U, 0x0BU, 0x88U,
        0x92U, 0x99U, 0x59U, 0xAEU, 0x76U, 0x6BU, 0xF5U, 0x12U
    };
    uint8_t zero16[16], one16[16], cur16[16], tr16[16];
    uint8_t zero32[32], one32[32], y32[32], y_xor_one[32], alpha32[32];
    uint8_t y_sq[32], lhs32[32], cur32[32];
    uint8_t elems[8][32];
    size_t i, k;

    memset(zero16, 0, sizeof(zero16));
    memset(one16, 0, sizeof(one16));
    one16[0] = 1U;
    memset(zero32, 0, sizeof(zero32));
    memset(one32, 0, sizeof(one32));
    one32[0] = 1U;
    memset(y32, 0, sizeof(y32));
    y32[16] = 1U;
    memset(y_xor_one, 0, sizeof(y_xor_one));
    y_xor_one[0] = 1U;
    y_xor_one[16] = 1U;
    memset(alpha32, 0, sizeof(alpha32));
    memcpy(&alpha32[0], alpha128, 16U);

    /* 1. Verify Tr_(GF(2^128)/GF(2))(x^127) == 1 */
    memset(tr16, 0, sizeof(tr16));
    memcpy(cur16, alpha128, 16U);
    for (k = 0U; k < 128U; k++) {
        for (i = 0U; i < 16U; i++) {
            tr16[i] ^= cur16[i];
        }
        areion_pq_gf128_mul(cur16, cur16, cur16);
    }
    check_bytes_eq("Tr_(GF(2^128)/GF(2))(x^127) == 1", tr16, one16, 16U);
    check_bytes_eq("(x^127)^(2^128) == x^127 in GF(2^128)", cur16, alpha128, 16U);

    /* 2. Verify Y^2 ^ Y == x^127 for Y = (0, 1) */
    areion_pq_gf256_field_mul(y_sq, y32, y32);
    for (i = 0U; i < 32U; i++) {
        lhs32[i] = (uint8_t)(y_sq[i] ^ y32[i]);
    }
    check_bytes_eq("GF(2^256) Y^2 ^ Y == x^127", lhs32, alpha32, 32U);

    /* 3. Verify Frobenius Y^(2^128) == Y ^ 1 and Y^(2^256) == Y */
    memcpy(cur32, y32, 32U);
    for (k = 0U; k < 128U; k++) {
        areion_pq_gf256_field_mul(cur32, cur32, cur32);
    }
    check_bytes_eq("GF(2^256) Frobenius Y^(2^128) == Y ^ 1", cur32, y_xor_one, 32U);
    for (k = 0U; k < 128U; k++) {
        areion_pq_gf256_field_mul(cur32, cur32, cur32);
    }
    check_bytes_eq("GF(2^256) Y^(2^256) == Y", cur32, y32, 32U);

    /* 4. Non-zero norm, non-vanishing z * (z ^ 1), and multiplicative inverse z * z_inv == 1 */
    memset(elems, 0, sizeof(elems));
    /* elems[0]: z = (0xe5da5595ee970b88929959ae766bf512 [LE], 1) */
    memcpy(&elems[0][0], special_a0_le, 16U);
    elems[0][16] = 1U;
    /* elems[1]: z = (0xe5da5595ee970b88929959ae766bf512 [BE bytes], 1) */
    memcpy(&elems[1][0], special_a0_be, 16U);
    elems[1][16] = 1U;
    /* elems[2]: z = (0, 1) = Y */
    memcpy(elems[2], y32, 32U);
    /* elems[3]: z = (1, 0) = 1 */
    memcpy(elems[3], one32, 32U);
    /* elems[4]: z = (x^127, 1) */
    memcpy(&elems[4][0], alpha128, 16U);
    elems[4][16] = 1U;
    /* elems[5]: z = (1, x^127) */
    elems[5][0] = 1U;
    memcpy(&elems[5][16], alpha128, 16U);
    /* elems[6], elems[7]: full 256-bit patterned elements */
    fill_pattern(elems[6], 32U, 0x3CU);
    fill_pattern(elems[7], 32U, 0xA9U);

    for (k = 0U; k < 8U; k++) {
        const uint8_t *z = elems[k];
        const uint8_t *a0 = &z[0];
        const uint8_t *a1 = &z[16];
        uint8_t a0_sq[16], a1_sq[16], a0_a1[16], alpha_a1_sq[16];
        uint8_t norm[16], norm_inv[16], a0_xor_a1[16];
        uint8_t z_inv_norm[32], z_inv_fermat[32], prod[32];

        /* Norm N(a0 + a1*Y) = a0^2 ^ (a0 * a1) ^ (x^127 * a1^2) in GF(2^128) */
        areion_pq_gf128_mul(a0_sq, a0, a0);
        areion_pq_gf128_mul(a1_sq, a1, a1);
        areion_pq_gf128_mul(a0_a1, a0, a1);
        areion_pq_gf128_mul(alpha_a1_sq, alpha128, a1_sq);
        for (i = 0U; i < 16U; i++) {
            norm[i] = (uint8_t)((uint32_t)a0_sq[i] ^ (uint32_t)a0_a1[i] ^ (uint32_t)alpha_a1_sq[i]);
            a0_xor_a1[i] = (uint8_t)(a0[i] ^ a1[i]);
        }
        check_true("GF(2^256) non-zero element has non-zero GF(2^128) norm",
                   memcmp(norm, zero16, 16U) != 0);

        gf128_inv_via_fermat(norm_inv, norm);
        areion_pq_gf128_mul(&z_inv_norm[0], a0_xor_a1, norm_inv);
        areion_pq_gf128_mul(&z_inv_norm[16], a1, norm_inv);

        gf256_inv_via_fermat(z_inv_fermat, z);
        check_bytes_eq("GF(2^256) Fermat inverse == norm-conjugate inverse",
                       z_inv_fermat, z_inv_norm, 32U);

        areion_pq_gf256_field_mul(prod, z, z_inv_norm);
        check_bytes_eq("GF256FieldMul(z, z_inv) == 1", prod, one32, 32U);
        areion_pq_gf256_field_mul(prod, z_inv_norm, z);
        check_bytes_eq("GF256FieldMul(z_inv, z) == 1", prod, one32, 32U);

        if (memcmp(z, one32, 32U) != 0) {
            uint8_t z_xor_one[32], idemp_prod[32];
            memcpy(z_xor_one, z, 32U);
            z_xor_one[0] ^= 1U;
            areion_pq_gf256_field_mul(idemp_prod, z, z_xor_one);
            check_true("GF(2^256) z * (z ^ 1) != 0 for z not in {0, 1}",
                       memcmp(idemp_prod, zero32, 32U) != 0);
        }

        /* In-place aliasing consistency */
        memcpy(prod, z, 32U);
        areion_pq_gf256_field_mul(prod, prod, z_inv_norm);
        check_bytes_eq("GF256FieldMul in-place out == a", prod, one32, 32U);
        memcpy(prod, z_inv_norm, 32U);
        areion_pq_gf256_field_mul(prod, z, prod);
        check_bytes_eq("GF256FieldMul in-place out == b", prod, one32, 32U);
    }

    /* 5. Deterministic GF256FieldMul KAT regression anchor (Y^2 + Y + x^127) */
    {
        static const uint8_t gf256_kat_want[32] = {
            0x59U, 0x5EU, 0xE5U, 0x69U, 0x05U, 0x1EU, 0xDCU, 0x61U,
            0x5CU, 0xD9U, 0x7BU, 0x6FU, 0x0CU, 0x97U, 0x89U, 0x6CU,
            0xCEU, 0x61U, 0x0BU, 0x7EU, 0xC5U, 0x5DU, 0x73U, 0x68U,
            0x0BU, 0xA3U, 0x16U, 0x5DU, 0x48U, 0x5FU, 0x95U, 0xCFU
        };
        uint8_t kat_a[32], kat_b[32], kat_out[32];
        fill_pattern(kat_a, 32U, 0x0CU);
        fill_pattern(kat_b, 32U, 0x0DU);
        areion_pq_gf256_field_mul(kat_out, kat_a, kat_b);
        check_bytes_eq("GF256FieldMul deterministic KAT", kat_out, gf256_kat_want, 32U);
    }
}

/* =========================================================================
 * 2. Track 2: SLH-DSA Tweakable Hash & Domain Separation Tests
 * ========================================================================= */

static void test_slh_tweakable_hashes(void) {
    uint8_t pk16[16], sk16[16], pk32[32], sk32[32];
    uint8_t kpub128[64], ksk128[64], kpub256[64], ksk256[64];
    uint8_t adrs_a[32], cadrs_a[16];
    uint8_t adrs4[4][32], prf4[4][32], prf1[32];
    size_t i;

    fill_pattern(pk16, 16U, 0x80U);
    fill_pattern(sk16, 16U, 0x81U);
    fill_pattern(pk32, 32U, 0x82U);
    fill_pattern(sk32, 32U, 0x83U);
    areion_pq_slh_expand_seed128(kpub128, ksk128, pk16, sk16);
    areion_pq_slh_expand_seed256(kpub256, ksk256, pk32, sk32);

    memset(adrs_a, 0, 32U);
    adrs_a[3] = 2U;  /* layer */
    adrs_a[15] = 7U; /* tree */
    adrs_a[19] = 3U; /* type */
    adrs_a[23] = 5U; /* keypair */
    adrs_a[27] = 1U; /* chain */
    adrs_a[31] = 9U; /* hash */
    areion_pq_slh_compact_adrs(cadrs_a, adrs_a);

    /* Any change to active ADRS fields must change compact ADRS and hash outputs */
    {
        static const size_t active_Indices[6] = { 3U, 15U, 19U, 23U, 27U, 31U };
        uint8_t adrs_b[32], cadrs_b[16];
        uint8_t m1[32], m2[32], out_a[32], out_b[32];
        fill_pattern(m1, 32U, 0x84U);
        fill_pattern(m2, 32U, 0x85U);
        for (i = 0U; i < 6U; i++) {
            size_t idx = active_Indices[i];
            memcpy(adrs_b, adrs_a, 32U);
            adrs_b[idx] ^= 1U;
            areion_pq_slh_compact_adrs(cadrs_b, adrs_b);
            check_true("SLHCompactADRS domain separation", memcmp(cadrs_a, cadrs_b, 16U) != 0);

            areion_pq_slh_f128(out_a, pk16, kpub128, adrs_a, m1);
            areion_pq_slh_f128(out_b, pk16, kpub128, adrs_b, m1);
            check_true("SLHF128 tweak separation", memcmp(out_a, out_b, 16U) != 0);

            areion_pq_slh_f256(out_a, kpub256, adrs_a, m1);
            areion_pq_slh_f256(out_b, kpub256, adrs_b, m1);
            check_true("SLHF256 tweak separation", memcmp(out_a, out_b, 32U) != 0);

            areion_pq_slh_f_tem256(out_a, kpub256, adrs_a, m1);
            areion_pq_slh_f_tem256(out_b, kpub256, adrs_b, m1);
            check_true("SLHFTEM256 tweak separation", memcmp(out_a, out_b, 32U) != 0);

            areion_pq_slh_h128(out_a, pk16, kpub128, adrs_a, m1, m2);
            areion_pq_slh_h128(out_b, pk16, kpub128, adrs_b, m1, m2);
            check_true("SLHH128 tweak separation", memcmp(out_a, out_b, 16U) != 0);

            areion_pq_slh_h256(out_a, kpub256, adrs_a, m1, m2);
            areion_pq_slh_h256(out_b, kpub256, adrs_b, m1, m2);
            check_true("SLHH256 tweak separation", memcmp(out_a, out_b, 32U) != 0);

            areion_pq_slh_f_asura128(out_a, pk16, adrs_a, m1);
            areion_pq_slh_f_asura128(out_b, pk16, adrs_b, m1);
            check_true("SLHFAsura128 tweak separation", memcmp(out_a, out_b, 16U) != 0);

            areion_pq_slh_f_asura256(out_a, pk32, adrs_a, m1);
            areion_pq_slh_f_asura256(out_b, pk32, adrs_b, m1);
            check_true("SLHFAsura256 tweak separation", memcmp(out_a, out_b, 32U) != 0);
        }
    }

    /* SLH-DSA-ASURA x4 vs single-lane equivalence + const 2D array macro check */
    {
        uint8_t m4_16[4][16], m4_32[4][32], out4_16[4][16], out4_32[4][32];
        uint8_t single16[16], single32[32];
        const uint8_t (*c_adrs4)[32] = (const uint8_t (*)[32])adrs4;
        const uint8_t (*c_m4_16)[16] = (const uint8_t (*)[16])m4_16;
        const uint8_t (*c_m4_32)[32] = (const uint8_t (*)[32])m4_32;

        for (i = 0U; i < 4U; i++) {
            fill_pattern(adrs4[i], 32U, (uint8_t)(0x88U + i));
            fill_pattern(m4_16[i], 16U, (uint8_t)(0x90U + i));
            fill_pattern(m4_32[i], 32U, (uint8_t)(0x94U + i));
        }
        areion_pq_slh_f_asura128x4(out4_16, pk16, adrs4, m4_16);
        areion_pq_slh_f_asura256x4(out4_32, pk32, adrs4, m4_32);
        for (i = 0U; i < 4U; i++) {
            areion_pq_slh_f_asura128(single16, pk16, c_adrs4[i], c_m4_16[i]);
            check_bytes_eq("SLHFAsura128x4 == SLHFAsura128", out4_16[i], single16, 16U);
            areion_pq_slh_f_asura256(single32, pk32, c_adrs4[i], c_m4_32[i]);
            check_bytes_eq("SLHFAsura256x4 == SLHFAsura256", out4_32[i], single32, 32U);
        }
        areion_pq_slh_f_asura128x4(out4_16, pk16, c_adrs4, c_m4_16);
        areion_pq_slh_f_asura256x4(out4_32, pk32, c_adrs4, c_m4_32);
    }

    for (i = 0U; i < 4U; i++) {
        fill_pattern(adrs4[i], 32U, (uint8_t)(0x88U + i));
    }
    areion_pq_slh_prf256x4(prf4, ksk256, adrs4);
    for (i = 0U; i < 4U; i++) {
        areion_pq_slh_prf256(prf1, ksk256, adrs4[i]);
        check_bytes_eq("SLHPRF256x4 == SLHPRF256", prf4[i], prf1, 32U);
    }

    {
        uint8_t wots_out4[4][32];
        uint8_t zero64[64];
        memset(zero64, 0, sizeof(zero64));
        memset(ksk256, 0xA5, sizeof(ksk256));
        areion_pq_slh_expand_seed256(kpub256, ksk256, pk32, NULL);
        check_bytes_eq("SLHExpandSeed256 sk_seed=NULL zeroes k_sk", ksk256, zero64, 64U);

        memset(wots_out4, 0, sizeof(wots_out4));
        areion_pq_wots_chain256x4_purec(
            wots_out4, (const uint8_t (*)[32])prf4, (const uint8_t (*)[32])adrs4,
            &kpub256[0], &kpub256[32], 0U, 0U);
        check_bytes_eq("wots_chain256x4_purec steps=0", &wots_out4[0][0], &prf4[0][0], 128U);

        areion_pq_wots_chain256x4_purec(
            wots_out4, (const uint8_t (*)[32])prf4, (const uint8_t (*)[32])adrs4,
            &kpub256[0], &kpub256[32], 2U, 3U);
        for (i = 0U; i < 4U; i++) {
            uint8_t cur[32], adrs_lane[32];
            uint32_t s;
            memcpy(cur, prf4[i], 32U);
            memcpy(adrs_lane, adrs4[i], 32U);
            for (s = 2U; s < 5U; s++) {
                areion_pq_store_be32(&adrs_lane[28], s);
                areion_pq_slh_f256(cur, kpub256, adrs_lane, cur);
            }
            check_bytes_eq("wots_chain256x4_purec steps=3 == SLHF256x3", wots_out4[i], cur, 32U);
        }
    }
}

/* =========================================================================
 * 3. Track 3: AreionKDF, TEM2-SIV & HPKE Roundtrip + Negative Tamper Tests
 * ========================================================================= */

static void test_kdf_siv_and_hpke(void) {
    static const size_t test_lens[7] = { 0U, 1U, 31U, 63U, 64U, 128U, 333U };
    uint8_t key[128], nonce[32], ad[192], pt[384], ct[384], dec[384], tag[32];
    uint8_t shared[32], info[32], dem_key[128], base_nonce[32];
    size_t idx, i;

    fill_pattern(key, sizeof(key), 0x90U);
    fill_pattern(nonce, sizeof(nonce), 0x91U);
    fill_pattern(ad, sizeof(ad), 0x92U);
    fill_pattern(pt, sizeof(pt), 0x93U);

    for (idx = 0U; idx < 7U; idx++) {
        size_t len = test_lens[idx];
        size_t ad_len = (idx * 29U) % sizeof(ad);

        areion_pq_tem2_siv_encrypt(ct, tag, key, nonce, ad, ad_len, pt, len);
        memset(dec, 0xAA, sizeof(dec));
        check_true("TEM2SIVDecrypt valid",
                   areion_pq_tem2_siv_decrypt(dec, key, nonce, ad, ad_len, ct, len, tag) == 1);
        if (len > 0U) {
            check_bytes_eq("TEM2SIVDecrypt plaintext match", dec, pt, len);

            /* In-place encryption and decryption */
            memcpy(dec, pt, len);
            areion_pq_tem2_siv_encrypt(dec, tag, key, nonce, ad, ad_len, dec, len);
            check_bytes_eq("TEM2SIVEncrypt in-place", dec, ct, len);
            check_true("TEM2SIVDecrypt in-place",
                       areion_pq_tem2_siv_decrypt(dec, key, nonce, ad, ad_len, dec, len, tag) == 1);
            check_bytes_eq("TEM2SIVDecrypt in-place pt match", dec, pt, len);
        }

        /* Negative tamper tests: tag, ciphertext, ad, nonce, key */
        tag[idx % 32U] ^= 0x01U;
        memset(dec, 0x55, sizeof(dec));
        check_true("TEM2SIVDecrypt rejects tampered tag",
                   areion_pq_tem2_siv_decrypt(dec, key, nonce, ad, ad_len, ct, len, tag) == 0);
        for (i = 0U; i < len; i++) {
            if (dec[i] != 0U) {
                (void)fprintf(stderr, "FAIL: TEM2SIVDecrypt did not zeroize output on tag failure\n");
                g_failures++;
                break;
            }
        }
        tag[idx % 32U] ^= 0x01U;

        if (len > 0U) {
            ct[len / 2U] ^= 0x80U;
            memset(dec, 0x55, sizeof(dec));
            check_true("TEM2SIVDecrypt rejects tampered ciphertext",
                       areion_pq_tem2_siv_decrypt(dec, key, nonce, ad, ad_len, ct, len, tag) == 0);
            for (i = 0U; i < len; i++) {
                if (dec[i] != 0U) {
                    (void)fprintf(stderr, "FAIL: TEM2SIVDecrypt did not zeroize output on ct tamper\n");
                    g_failures++;
                    break;
                }
            }
            ct[len / 2U] ^= 0x80U;
        }

        if (ad_len > 0U) {
            ad[0] ^= 0x01U;
            check_true("TEM2SIVDecrypt rejects tampered AD",
                       areion_pq_tem2_siv_decrypt(dec, key, nonce, ad, ad_len, ct, len, tag) == 0);
            ad[0] ^= 0x01U;
        }
    }

    /* HPKE deterministic seal/open + tamper tests */
    fill_pattern(shared, sizeof(shared), 0x94U);
    fill_pattern(info, sizeof(info), 0x95U);

    /* KDF and SIV boundary cases: out_len=0, secret_len=32/context_len=32, context_len=48, pt_len=0/ad_len=64 */
    memset(dem_key, 0xCC, sizeof(dem_key));
    areion_pq_kdf_expand(dem_key, 0U, shared, 32U, info, 32U);
    check_true("KDFExpand out_len=0 preserves dst", dem_key[0] == 0xCCU);
    areion_pq_kdf_expand(dem_key, 64U, shared, 32U, info, 32U);
    areion_pq_kdf_expand(dem_key, 64U, key, 48U, ad, 48U);
    areion_pq_tem2_siv_encrypt(ct, tag, key, nonce, ad, 64U, pt, 0U);
    check_true("TEM2SIVDecrypt pt_len=0 ad_len=64",
               areion_pq_tem2_siv_decrypt(dec, key, nonce, ad, 64U, ct, 0U, tag) == 1);

    areion_pq_hpke_derive_keys(dem_key, base_nonce, shared, info, sizeof(info));
    areion_pq_hpke_seal_det(ct, tag, shared, info, sizeof(info), 42ULL, ad, 37U, pt, 145U);
    memset(dec, 0x77, sizeof(dec));
    check_true("HPKEOpenDet valid",
               areion_pq_hpke_open_det(dec, shared, info, sizeof(info), 42ULL, ad, 37U, ct, 145U, tag) == 1);
    check_bytes_eq("HPKEOpenDet plaintext match", dec, pt, 145U);

    /* Wrong sequence number must fail authentication and zeroize dec */
    memset(dec, 0x77, sizeof(dec));
    check_true("HPKEOpenDet rejects wrong seq",
               areion_pq_hpke_open_det(dec, shared, info, sizeof(info), 43ULL, ad, 37U, ct, 145U, tag) == 0);
    for (i = 0U; i < 145U; i++) {
        if (dec[i] != 0U) {
            (void)fprintf(stderr, "FAIL: HPKEOpenDet did not zeroize output on failure\n");
            g_failures++;
            break;
        }
    }

    /* ASURA-SIV & HPKE-ASURA roundtrip, in-place, and tamper tests across all 11 lengths */
    {
        static const size_t asura_lens[11] = { 0U, 1U, 15U, 16U, 31U, 32U, 33U, 64U, 128U, 129U, 333U };
        static const size_t asura_ad_lens[11] = { 0U, 1U, 15U, 16U, 31U, 32U, 33U, 64U, 128U, 129U, 191U };
        uint8_t asura_key[64], asura_dem[64], asura_bn[32];

        fill_pattern(asura_key, sizeof(asura_key), 0x96U);
        for (idx = 0U; idx < 11U; idx++) {
            size_t len = asura_lens[idx];
            size_t ad_len = asura_ad_lens[idx];

            areion_pq_asura_siv_encrypt(ct, tag, asura_key, nonce, ad, ad_len, pt, len);
            memset(dec, 0xAA, sizeof(dec));
            check_true("AsuraSIVDecrypt valid",
                       areion_pq_asura_siv_decrypt(dec, asura_key, nonce, ad, ad_len, ct, len, tag) == 1);
            if (len > 0U) {
                check_bytes_eq("AsuraSIVDecrypt plaintext match", dec, pt, len);

                memcpy(dec, pt, len);
                areion_pq_asura_siv_encrypt(dec, tag, asura_key, nonce, ad, ad_len, dec, len);
                check_bytes_eq("AsuraSIVEncrypt in-place", dec, ct, len);
                check_true("AsuraSIVDecrypt in-place",
                           areion_pq_asura_siv_decrypt(dec, asura_key, nonce, ad, ad_len, dec, len, tag) == 1);
                check_bytes_eq("AsuraSIVDecrypt in-place pt match", dec, pt, len);
            }

            tag[idx & 31U] ^= 0x01U;
            memset(dec, 0x55, sizeof(dec));
            check_true("AsuraSIVDecrypt rejects tampered tag",
                       areion_pq_asura_siv_decrypt(dec, asura_key, nonce, ad, ad_len, ct, len, tag) == 0);
            for (i = 0U; i < len; i++) {
                if (dec[i] != 0U) {
                    (void)fprintf(stderr, "FAIL: AsuraSIVDecrypt did not zeroize output on tag failure\n");
                    g_failures++;
                    break;
                }
            }
            tag[idx & 31U] ^= 0x01U;

            if (len > 0U) {
                ct[len >> 1U] ^= 0x80U;
                memset(dec, 0x55, sizeof(dec));
                check_true("AsuraSIVDecrypt rejects tampered ciphertext",
                           areion_pq_asura_siv_decrypt(dec, asura_key, nonce, ad, ad_len, ct, len, tag) == 0);
                for (i = 0U; i < len; i++) {
                    if (dec[i] != 0U) {
                        (void)fprintf(stderr, "FAIL: AsuraSIVDecrypt did not zeroize output on ct tamper\n");
                        g_failures++;
                        break;
                    }
                }
                ct[len >> 1U] ^= 0x80U;
            }

            if (ad_len > 0U) {
                ad[0] ^= 0x01U;
                check_true("AsuraSIVDecrypt rejects tampered AD",
                           areion_pq_asura_siv_decrypt(dec, asura_key, nonce, ad, ad_len, ct, len, tag) == 0);
                ad[0] ^= 0x01U;
            }

            nonce[idx & 31U] ^= 0x04U;
            check_true("AsuraSIVDecrypt rejects tampered nonce",
                       areion_pq_asura_siv_decrypt(dec, asura_key, nonce, ad, ad_len, ct, len, tag) == 0);
            nonce[idx & 31U] ^= 0x04U;

            asura_key[idx & 31U] ^= 0x08U;
            check_true("AsuraSIVDecrypt rejects tampered K_mac",
                       areion_pq_asura_siv_decrypt(dec, asura_key, nonce, ad, ad_len, ct, len, tag) == 0);
            asura_key[idx & 31U] ^= 0x08U;

            if (len > 0U) {
                asura_key[32U + (idx & 31U)] ^= 0x10U;
                check_true("AsuraSIVDecrypt rejects tampered K_enc",
                           areion_pq_asura_siv_decrypt(dec, asura_key, nonce, ad, ad_len, ct, len, tag) == 0);
                asura_key[32U + (idx & 31U)] ^= 0x10U;
            }
        }

        areion_pq_hpke_asura_derive_keys(asura_dem, asura_bn, shared, info, sizeof(info));
        areion_pq_hpke_asura_seal_det(ct, tag, shared, info, sizeof(info), 99ULL, ad, 37U, pt, 145U);
        memset(dec, 0x77, sizeof(dec));
        check_true("HPKEAsuraOpenDet valid",
                   areion_pq_hpke_asura_open_det(dec, shared, info, sizeof(info), 99ULL, ad, 37U, ct, 145U, tag) == 1);
        check_bytes_eq("HPKEAsuraOpenDet plaintext match", dec, pt, 145U);

        memset(dec, 0x77, sizeof(dec));
        check_true("HPKEAsuraOpenDet rejects wrong seq",
                   areion_pq_hpke_asura_open_det(dec, shared, info, sizeof(info), 100ULL, ad, 37U, ct, 145U, tag) == 0);
        for (i = 0U; i < 145U; i++) {
            if (dec[i] != 0U) {
                (void)fprintf(stderr, "FAIL: HPKEAsuraOpenDet did not zeroize output on failure\n");
                g_failures++;
                break;
            }
        }
    }
}

static int is_nonzero_buf(const uint8_t *buf, size_t n) {
    size_t i;
    uint8_t acc = 0U;
    for (i = 0U; i < n; i++) {
        acc |= buf[i];
    }
    return acc != 0U;
}

static void xor_bufs4(uint8_t *dst, const uint8_t *a, const uint8_t *b, const uint8_t *c, const uint8_t *d, size_t n) {
    size_t i;
    for (i = 0U; i < n; i++) {
        dst[i] = (uint8_t)((uint32_t)a[i] ^ (uint32_t)b[i] ^ (uint32_t)c[i] ^ (uint32_t)d[i]);
    }
}

static void test_cryptographic_invariants(void) {
    uint8_t siv_key[128], nonce[32], shared[32];
    static const uint8_t hpke_info[] = "areion-pq-hpke-invariant-info";
    uint8_t b0[64], b1[64], b2[64], b3[64];
    uint8_t orig2[128], swap2[128], orig4[256], swap4[256];
    uint8_t ct[520], dec[520], tag1[32], tag2[32], ct2[520];
    size_t i;
    unsigned int c_val;

    fill_pattern(siv_key, sizeof(siv_key), 0x31U);
    fill_pattern(nonce, sizeof(nonce), 0x51U);
    fill_pattern(shared, sizeof(shared), 0x71U);
    fill_pattern(b0, sizeof(b0), 0x11U);
    fill_pattern(b1, sizeof(b1), 0x23U);
    fill_pattern(b2, sizeof(b2), 0x47U);
    fill_pattern(b3, sizeof(b3), 0x89U);

    memcpy(&orig2[0], b0, 64U);
    memcpy(&orig2[64], b1, 64U);

    /* 1. 2-block AD & PT chunk-swap non-collision for c in {0, 1} */
    for (c_val = 0U; c_val <= 1U; c_val++) {
        memcpy(&swap2[0], b1, 64U);
        memcpy(&swap2[64], b0, 64U);
        swap2[0] ^= (uint8_t)c_val;
        swap2[64] ^= (uint8_t)c_val;

        areion_pq_tem2_siv_encrypt(ct, tag1, siv_key, nonce, orig2, 128U, b2, 64U);
        areion_pq_tem2_siv_encrypt(ct2, tag2, siv_key, nonce, swap2, 128U, b2, 64U);
        check_true("TEM2-SIV 2-block AD swap distinct tag", memcmp(tag1, tag2, 32U) != 0);
        check_true("TEM2-SIV rejects swapped AD",
                   areion_pq_tem2_siv_decrypt(dec, siv_key, nonce, swap2, 128U, ct, 64U, tag1) == 0);

        areion_pq_tem2_siv_encrypt(ct, tag1, siv_key, nonce, b2, 64U, orig2, 128U);
        areion_pq_tem2_siv_encrypt(ct2, tag2, siv_key, nonce, b2, 64U, swap2, 128U);
        check_true("TEM2-SIV 2-block PT swap distinct tag", memcmp(tag1, tag2, 32U) != 0);

        areion_pq_hpke_seal_det(ct, tag1, shared, hpke_info, sizeof(hpke_info) - 1U, 7ULL, orig2, 128U, b2, 64U);
        check_true("HPKEOpenDet rejects swapped AD",
                   areion_pq_hpke_open_det(dec, shared, hpke_info, sizeof(hpke_info) - 1U, 7ULL, swap2, 128U, ct, 64U, tag1) == 0);
    }

    /* 4-block cyclic swap non-collision */
    memcpy(&orig4[0], b0, 64U);
    memcpy(&orig4[64], b1, 64U);
    memcpy(&orig4[128], b2, 64U);
    memcpy(&orig4[192], b3, 64U);
    memcpy(&swap4[0], b1, 64U);
    memcpy(&swap4[64], b2, 64U);
    memcpy(&swap4[128], b3, 64U);
    memcpy(&swap4[192], b0, 64U);
    areion_pq_tem2_siv_encrypt(ct, tag1, siv_key, nonce, orig4, 256U, orig4, 256U);
    check_true("TEM2-SIV rejects 4-block swapped AD",
               areion_pq_tem2_siv_decrypt(dec, siv_key, nonce, swap4, 256U, ct, 256U, tag1) == 0);
    areion_pq_tem2_siv_encrypt(ct2, tag2, siv_key, nonce, orig4, 256U, swap4, 256U);
    check_true("TEM2-SIV 4-block PT swap distinct tag", memcmp(tag1, tag2, 32U) != 0);

    /* 2. Self-cancellation resistance: A || (A ^ c) vs C || (C ^ c) */
    for (c_val = 0U; c_val < 4U; c_val++) {
        uint8_t pair_a[128], pair_c[128];
        memcpy(&pair_a[0], b0, 64U);
        memcpy(&pair_a[64], b0, 64U);
        pair_a[64] ^= (uint8_t)c_val;
        memcpy(&pair_c[0], b2, 64U);
        memcpy(&pair_c[64], b2, 64U);
        pair_c[64] ^= (uint8_t)c_val;

        areion_pq_tem2_siv_encrypt(ct, tag1, siv_key, nonce, pair_a, 128U, NULL, 0U);
        areion_pq_tem2_siv_encrypt(ct2, tag2, siv_key, nonce, pair_c, 128U, NULL, 0U);
        check_true("TEM2-SIV AD self-cancellation resistance", memcmp(tag1, tag2, 32U) != 0);

        areion_pq_tem2_siv_encrypt(ct, tag1, siv_key, nonce, NULL, 0U, pair_a, 128U);
        areion_pq_tem2_siv_encrypt(ct2, tag2, siv_key, nonce, NULL, 0U, pair_c, 128U);
        check_true("TEM2-SIV PT self-cancellation resistance", memcmp(tag1, tag2, 32U) != 0);
    }

    /* 3. Trailing-zero-extension & 0..520 B sweep */
    {
        static const size_t zlens[] = { 0U, 1U, 63U, 64U, 65U, 255U, 256U };
        uint8_t zbuf[300];
        memset(zbuf, 0, sizeof(zbuf));
        for (i = 0U; i < sizeof(zlens) / sizeof(zlens[0]); i++) {
            size_t l = zlens[i];
            areion_pq_tem2_siv_encrypt(ct, tag1, siv_key, nonce, zbuf, l, b0, 32U);
            areion_pq_tem2_siv_encrypt(ct2, tag2, siv_key, nonce, zbuf, l + 1U, b0, 32U);
            check_true("TEM2-SIV AD trailing-zero distinct tag", memcmp(tag1, tag2, 32U) != 0);

            areion_pq_tem2_siv_encrypt(ct, tag1, siv_key, nonce, b0, 32U, zbuf, l);
            areion_pq_tem2_siv_encrypt(ct2, tag2, siv_key, nonce, b0, 32U, zbuf, l + 1U);
            check_true("TEM2-SIV PT trailing-zero distinct tag", memcmp(tag1, tag2, 32U) != 0);
        }
    }
    {
        uint8_t sweep_ad[520], sweep_pt[520];
        size_t len;
        fill_pattern(sweep_ad, sizeof(sweep_ad), 0x41U);
        fill_pattern(sweep_pt, sizeof(sweep_pt), 0x67U);
        for (len = 0U; len <= 520U; len += 13U) {
            areion_pq_tem2_siv_encrypt(ct, tag1, siv_key, nonce, sweep_ad, 520U - len, sweep_pt, len);
            if (areion_pq_tem2_siv_decrypt(dec, siv_key, nonce, sweep_ad, 520U - len, ct, len, tag1) != 1 ||
                (len > 0U && memcmp(dec, sweep_pt, len) != 0)) {
                (void)fprintf(stderr, "FAIL: TEM2-SIV length sweep failed at len=%u\n", (unsigned)len);
                g_failures++;
                break;
            }
        }
    }

    /* 4. First-order 4-point non-affinity: f(a) ^ f(b) ^ f(c) ^ f(a ^ b ^ c) != 0 */
    {
        uint8_t in_a[128], in_b[128], in_c[128], in_d[128];
        uint8_t o_a[128], o_b[128], o_c[128], o_d[128], quad[128];
        uint8_t t_a[32], t_b[32], t_c[32], t_d[32];
        uint8_t pk_seed[16], k64[64], adrs[32];
        uint8_t adrs4_a[4][32], adrs4_b[4][32], adrs4_c[4][32], adrs4_d[4][32];
        uint8_t prf4_a[4][32], prf4_b[4][32], prf4_c[4][32], prf4_d[4][32];

        fill_pattern(in_a, sizeof(in_a), 0x15U);
        fill_pattern(in_b, sizeof(in_b), 0x5AU);
        fill_pattern(in_c, sizeof(in_c), 0xA3U);
        for (i = 0U; i < sizeof(in_d); i++) {
            in_d[i] = (uint8_t)((uint32_t)in_a[i] ^ (uint32_t)in_b[i] ^ (uint32_t)in_c[i]);
        }
        fill_pattern(pk_seed, sizeof(pk_seed), 0x33U);
        fill_pattern(k64, sizeof(k64), 0x77U);
        fill_pattern(adrs, sizeof(adrs), 0x99U);

        areion_pq_kdf_expand(o_a, 64U, k64, 32U, in_a, 64U);
        areion_pq_kdf_expand(o_b, 64U, k64, 32U, in_b, 64U);
        areion_pq_kdf_expand(o_c, 64U, k64, 32U, in_c, 64U);
        areion_pq_kdf_expand(o_d, 64U, k64, 32U, in_d, 64U);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 64U);
        check_true("KDFExpand non-affine", is_nonzero_buf(quad, 64U));

        areion_pq_tem2_siv_encrypt(o_a, t_a, siv_key, nonce, b0, 32U, in_a, 128U);
        areion_pq_tem2_siv_encrypt(o_b, t_b, siv_key, nonce, b0, 32U, in_b, 128U);
        areion_pq_tem2_siv_encrypt(o_c, t_c, siv_key, nonce, b0, 32U, in_c, 128U);
        areion_pq_tem2_siv_encrypt(o_d, t_d, siv_key, nonce, b0, 32U, in_d, 128U);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 128U);
        check_true("TEM2SIV CT non-affine", is_nonzero_buf(quad, 128U));
        xor_bufs4(quad, t_a, t_b, t_c, t_d, 32U);
        check_true("TEM2SIV Tag non-affine", is_nonzero_buf(quad, 32U));

        areion_pq_slh_prf128(o_a, k64, in_a);
        areion_pq_slh_prf128(o_b, k64, in_b);
        areion_pq_slh_prf128(o_c, k64, in_c);
        areion_pq_slh_prf128(o_d, k64, in_d);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 16U);
        check_true("SLHPRF128 non-affine", is_nonzero_buf(quad, 16U));

        areion_pq_slh_prf256(o_a, k64, in_a);
        areion_pq_slh_prf256(o_b, k64, in_b);
        areion_pq_slh_prf256(o_c, k64, in_c);
        areion_pq_slh_prf256(o_d, k64, in_d);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 32U);
        check_true("SLHPRF256 non-affine", is_nonzero_buf(quad, 32U));

        memcpy(&adrs4_a[0][0], in_a, 128U);
        memcpy(&adrs4_b[0][0], in_b, 128U);
        memcpy(&adrs4_c[0][0], in_c, 128U);
        memcpy(&adrs4_d[0][0], in_d, 128U);
        areion_pq_slh_prf256x4(prf4_a, k64, adrs4_a);
        areion_pq_slh_prf256x4(prf4_b, k64, adrs4_b);
        areion_pq_slh_prf256x4(prf4_c, k64, adrs4_c);
        areion_pq_slh_prf256x4(prf4_d, k64, adrs4_d);
        xor_bufs4(quad, &prf4_a[0][0], &prf4_b[0][0], &prf4_c[0][0], &prf4_d[0][0], 128U);
        check_true("SLHPRF256x4 non-affine", is_nonzero_buf(quad, 128U));

        areion_pq_slh_f128(o_a, pk_seed, k64, adrs, in_a);
        areion_pq_slh_f128(o_b, pk_seed, k64, adrs, in_b);
        areion_pq_slh_f128(o_c, pk_seed, k64, adrs, in_c);
        areion_pq_slh_f128(o_d, pk_seed, k64, adrs, in_d);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 16U);
        check_true("SLHF128 non-affine", is_nonzero_buf(quad, 16U));

        areion_pq_slh_f256(o_a, k64, adrs, in_a);
        areion_pq_slh_f256(o_b, k64, adrs, in_b);
        areion_pq_slh_f256(o_c, k64, adrs, in_c);
        areion_pq_slh_f256(o_d, k64, adrs, in_d);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 32U);
        check_true("SLHF256 non-affine", is_nonzero_buf(quad, 32U));

        areion_pq_slh_f_tem256(o_a, k64, adrs, in_a);
        areion_pq_slh_f_tem256(o_b, k64, adrs, in_b);
        areion_pq_slh_f_tem256(o_c, k64, adrs, in_c);
        areion_pq_slh_f_tem256(o_d, k64, adrs, in_d);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 32U);
        check_true("SLHFTEM256 non-affine", is_nonzero_buf(quad, 32U));

        areion_pq_slh_h128(o_a, pk_seed, k64, adrs, &in_a[0], &in_a[16]);
        areion_pq_slh_h128(o_b, pk_seed, k64, adrs, &in_b[0], &in_b[16]);
        areion_pq_slh_h128(o_c, pk_seed, k64, adrs, &in_c[0], &in_c[16]);
        areion_pq_slh_h128(o_d, pk_seed, k64, adrs, &in_d[0], &in_d[16]);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 16U);
        check_true("SLHH128 non-affine", is_nonzero_buf(quad, 16U));

        areion_pq_slh_h256(o_a, k64, adrs, &in_a[0], &in_a[32]);
        areion_pq_slh_h256(o_b, k64, adrs, &in_b[0], &in_b[32]);
        areion_pq_slh_h256(o_c, k64, adrs, &in_c[0], &in_c[32]);
        areion_pq_slh_h256(o_d, k64, adrs, &in_d[0], &in_d[32]);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 32U);
        check_true("SLHH256 non-affine", is_nonzero_buf(quad, 32U));

        areion_pq_slh_tl128(o_a, k64, adrs, in_a, 4U);
        areion_pq_slh_tl128(o_b, k64, adrs, in_b, 4U);
        areion_pq_slh_tl128(o_c, k64, adrs, in_c, 4U);
        areion_pq_slh_tl128(o_d, k64, adrs, in_d, 4U);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 16U);
        check_true("SLHTl128 non-affine", is_nonzero_buf(quad, 16U));

        areion_pq_slh_tl256(o_a, k64, adrs, in_a, 4U);
        areion_pq_slh_tl256(o_b, k64, adrs, in_b, 4U);
        areion_pq_slh_tl256(o_c, k64, adrs, in_c, 4U);
        areion_pq_slh_tl256(o_d, k64, adrs, in_d, 4U);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 32U);
        check_true("SLHTl256 non-affine", is_nonzero_buf(quad, 32U));
    }

    /* 5. ASURA-PQ Mandatory 4 Cryptographic Invariant Checks */
    {
        static const size_t shipped_lens[11] = { 0U, 1U, 15U, 16U, 31U, 32U, 33U, 64U, 128U, 129U, 333U };
        static const size_t zlens_asura[] = { 0U, 1U, 15U, 16U, 31U, 32U, 33U, 63U, 64U, 127U, 128U, 129U };
        uint8_t asura_key[64], pk16[16], pk32[32], adrs[32], tweak16[16];
        uint8_t in_a[336], in_b[336], in_c[336], in_d[336];
        uint8_t o_a[336], o_b[336], o_c[336], o_d[336], quad[336];
        uint8_t t_a[32], t_b[32], t_c[32], t_d[32];
        size_t l_idx;

        /* State width check: narrowest internal state width is 256 bits (32 bytes) */
        check_true("ASURA-PQ narrowest state width == 256 bits",
                   AREION_PQ_STATE256_SIZE == 32U && AREION_PQ_ASURA_SIV_TAG_SIZE == 32U);

        fill_pattern(asura_key, sizeof(asura_key), 0x37U);
        fill_pattern(pk16, sizeof(pk16), 0x45U);
        fill_pattern(pk32, sizeof(pk32), 0x49U);
        fill_pattern(adrs, sizeof(adrs), 0x5DU);
        fill_pattern(tweak16, sizeof(tweak16), 0x6BU);
        fill_pattern(in_a, sizeof(in_a), 0x19U);
        fill_pattern(in_b, sizeof(in_b), 0x6CU);
        fill_pattern(in_c, sizeof(in_c), 0xB7U);
        for (i = 0U; i < sizeof(in_d); i++) {
            in_d[i] = (uint8_t)((uint32_t)in_a[i] ^ (uint32_t)in_b[i] ^ (uint32_t)in_c[i]);
        }

        /* Invariant 1: 4-point non-affinity across SLH-F-ASURA & ASURA-SIV at every shipped length */
        areion_pq_slh_f_asura128(o_a, pk16, adrs, in_a);
        areion_pq_slh_f_asura128(o_b, pk16, adrs, in_b);
        areion_pq_slh_f_asura128(o_c, pk16, adrs, in_c);
        areion_pq_slh_f_asura128(o_d, pk16, adrs, in_d);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 16U);
        check_true("SLHFAsura128 non-affine in data", is_nonzero_buf(quad, 16U));

        areion_pq_slh_f_asura256(o_a, pk32, adrs, in_a);
        areion_pq_slh_f_asura256(o_b, pk32, adrs, in_b);
        areion_pq_slh_f_asura256(o_c, pk32, adrs, in_c);
        areion_pq_slh_f_asura256(o_d, pk32, adrs, in_d);
        xor_bufs4(quad, o_a, o_b, o_c, o_d, 32U);
        check_true("SLHFAsura256 non-affine in data", is_nonzero_buf(quad, 32U));

        {
            uint8_t adrs4[4][32], m4_16_a[4][16], m4_16_b[4][16], m4_16_c[4][16], m4_16_d[4][16];
            uint8_t m4_32_a[4][32], m4_32_b[4][32], m4_32_c[4][32], m4_32_d[4][32];
            uint8_t out4_16_a[4][16], out4_16_b[4][16], out4_16_c[4][16], out4_16_d[4][16];
            uint8_t out4_32_a[4][32], out4_32_b[4][32], out4_32_c[4][32], out4_32_d[4][32];

            fill_pattern(&adrs4[0][0], sizeof(adrs4), 0x2DU);
            memcpy(m4_16_a, in_a, 64U);
            memcpy(m4_16_b, in_b, 64U);
            memcpy(m4_16_c, in_c, 64U);
            memcpy(m4_16_d, in_d, 64U);
            areion_pq_slh_f_asura128x4(out4_16_a, pk16, adrs4, m4_16_a);
            areion_pq_slh_f_asura128x4(out4_16_b, pk16, adrs4, m4_16_b);
            areion_pq_slh_f_asura128x4(out4_16_c, pk16, adrs4, m4_16_c);
            areion_pq_slh_f_asura128x4(out4_16_d, pk16, adrs4, m4_16_d);
            xor_bufs4(quad, &out4_16_a[0][0], &out4_16_b[0][0], &out4_16_c[0][0], &out4_16_d[0][0], 64U);
            check_true("SLHFAsura128x4 non-affine", is_nonzero_buf(quad, 64U));

            memcpy(m4_32_a, in_a, 128U);
            memcpy(m4_32_b, in_b, 128U);
            memcpy(m4_32_c, in_c, 128U);
            memcpy(m4_32_d, in_d, 128U);
            areion_pq_slh_f_asura256x4(out4_32_a, pk32, adrs4, m4_32_a);
            areion_pq_slh_f_asura256x4(out4_32_b, pk32, adrs4, m4_32_b);
            areion_pq_slh_f_asura256x4(out4_32_c, pk32, adrs4, m4_32_c);
            areion_pq_slh_f_asura256x4(out4_32_d, pk32, adrs4, m4_32_d);
            xor_bufs4(quad, &out4_32_a[0][0], &out4_32_b[0][0], &out4_32_c[0][0], &out4_32_d[0][0], 128U);
            check_true("SLHFAsura256x4 non-affine", is_nonzero_buf(quad, 128U));
        }

        for (l_idx = 0U; l_idx < 11U; l_idx++) {
            size_t len = shipped_lens[l_idx];
            if (len == 0U) {
                /* For len=0, test 4-point non-affinity in nonce (empty AD/PT) and in 32B AD */
                areion_pq_asura_siv_encrypt(NULL, t_a, asura_key, in_a, NULL, 0U, NULL, 0U);
                areion_pq_asura_siv_encrypt(NULL, t_b, asura_key, in_b, NULL, 0U, NULL, 0U);
                areion_pq_asura_siv_encrypt(NULL, t_c, asura_key, in_c, NULL, 0U, NULL, 0U);
                areion_pq_asura_siv_encrypt(NULL, t_d, asura_key, in_d, NULL, 0U, NULL, 0U);
                xor_bufs4(quad, t_a, t_b, t_c, t_d, 32U);
                check_true("AsuraSIV len=0 Tag non-affine in nonce", is_nonzero_buf(quad, 32U));
            } else {
                areion_pq_asura_siv_encrypt(o_a, t_a, asura_key, nonce, b0, 32U, in_a, len);
                areion_pq_asura_siv_encrypt(o_b, t_b, asura_key, nonce, b0, 32U, in_b, len);
                areion_pq_asura_siv_encrypt(o_c, t_c, asura_key, nonce, b0, 32U, in_c, len);
                areion_pq_asura_siv_encrypt(o_d, t_d, asura_key, nonce, b0, 32U, in_d, len);
                xor_bufs4(quad, t_a, t_b, t_c, t_d, 32U);
                check_true("AsuraSIV Tag non-affine in PT", is_nonzero_buf(quad, 32U));
                xor_bufs4(quad, o_a, o_b, o_c, o_d, len);
                check_true("AsuraSIV CT non-affine in PT", is_nonzero_buf(quad, len));
            }
            /* Also test 4-point non-affinity in AD across every shipped length */
            if (len > 0U) {
                areion_pq_asura_siv_encrypt(o_a, t_a, asura_key, nonce, in_a, len, b0, 32U);
                areion_pq_asura_siv_encrypt(o_b, t_b, asura_key, nonce, in_b, len, b0, 32U);
                areion_pq_asura_siv_encrypt(o_c, t_c, asura_key, nonce, in_c, len, b0, 32U);
                areion_pq_asura_siv_encrypt(o_d, t_d, asura_key, nonce, in_d, len, b0, 32U);
                xor_bufs4(quad, t_a, t_b, t_c, t_d, 32U);
                check_true("AsuraSIV Tag non-affine in AD", is_nonzero_buf(quad, 32U));
            }
        }

        /* Invariant 2: Chunk-swap (2x32B & 4x32B), AD/PT boundary shift, and trailing-zero non-collision */
        {
            uint8_t blk_orig2[64], blk_swap2[64], blk_orig4[128], blk_swap4[128];
            memcpy(&blk_orig2[0], b0, 32U);
            memcpy(&blk_orig2[32], b1, 32U);
            for (c_val = 0U; c_val <= 1U; c_val++) {
                memcpy(&blk_swap2[0], b1, 32U);
                memcpy(&blk_swap2[32], b0, 32U);
                blk_swap2[0] ^= (uint8_t)c_val;
                blk_swap2[32] ^= (uint8_t)c_val;

                areion_pq_asura_siv_encrypt(ct, tag1, asura_key, nonce, blk_orig2, 64U, b2, 32U);
                areion_pq_asura_siv_encrypt(ct2, tag2, asura_key, nonce, blk_swap2, 64U, b2, 32U);
                check_true("AsuraSIV 2-block AD swap distinct tag", memcmp(tag1, tag2, 32U) != 0);

                areion_pq_asura_siv_encrypt(ct, tag1, asura_key, nonce, b2, 32U, blk_orig2, 64U);
                areion_pq_asura_siv_encrypt(ct2, tag2, asura_key, nonce, b2, 32U, blk_swap2, 64U);
                check_true("AsuraSIV 2-block PT swap distinct tag", memcmp(tag1, tag2, 32U) != 0);
            }

            memcpy(&blk_orig4[0], b0, 32U);
            memcpy(&blk_orig4[32], b1, 32U);
            memcpy(&blk_orig4[64], b2, 32U);
            memcpy(&blk_orig4[96], b3, 32U);
            memcpy(&blk_swap4[0], b1, 32U);
            memcpy(&blk_swap4[32], b2, 32U);
            memcpy(&blk_swap4[64], b3, 32U);
            memcpy(&blk_swap4[96], b0, 32U);
            areion_pq_asura_siv_encrypt(ct, tag1, asura_key, nonce, blk_orig4, 128U, blk_orig4, 128U);
            check_true("AsuraSIV rejects 4-block swapped AD",
                       areion_pq_asura_siv_decrypt(dec, asura_key, nonce, blk_swap4, 128U, ct, 128U, tag1) == 0);
            areion_pq_asura_siv_encrypt(ct2, tag2, asura_key, nonce, blk_orig4, 128U, blk_swap4, 128U);
            check_true("AsuraSIV 4-block PT swap distinct tag", memcmp(tag1, tag2, 32U) != 0);
        }

        /* AD/PT boundary-shift non-collision (both patterned and all-zero streams) */
        {
            static const size_t splits[5] = { 0U, 16U, 32U, 48U, 64U };
            uint8_t bnd_tags[5][32], z_tags[3][32], zstream[64];
            size_t s_a, s_b;

            for (s_a = 0U; s_a < 5U; s_a++) {
                size_t k_split = splits[s_a];
                areion_pq_asura_siv_encrypt(
                    ct, bnd_tags[s_a], asura_key, nonce,
                    in_a, k_split, &in_a[k_split], 64U - k_split);
            }
            for (s_a = 0U; s_a < 5U; s_a++) {
                for (s_b = s_a + 1U; s_b < 5U; s_b++) {
                    check_true("AsuraSIV AD/PT boundary shift non-collision",
                               memcmp(bnd_tags[s_a], bnd_tags[s_b], 32U) != 0);
                }
            }

            memset(zstream, 0, sizeof(zstream));
            areion_pq_asura_siv_encrypt(ct, z_tags[0], asura_key, nonce, zstream, 64U, NULL, 0U);
            areion_pq_asura_siv_encrypt(ct, z_tags[1], asura_key, nonce, zstream, 32U, zstream, 32U);
            areion_pq_asura_siv_encrypt(ct, z_tags[2], asura_key, nonce, NULL, 0U, zstream, 64U);
            check_true("AsuraSIV zero AD(64)||PT(0) != AD(32)||PT(32)", memcmp(z_tags[0], z_tags[1], 32U) != 0);
            check_true("AsuraSIV zero AD(64)||PT(0) != AD(0)||PT(64)", memcmp(z_tags[0], z_tags[2], 32U) != 0);
            check_true("AsuraSIV zero AD(32)||PT(32) != AD(0)||PT(64)", memcmp(z_tags[1], z_tags[2], 32U) != 0);
        }

        /* Trailing-zero-extension non-collision */
        {
            uint8_t zbuf[160];
            memset(zbuf, 0, sizeof(zbuf));
            for (i = 0U; i < sizeof(zlens_asura) / sizeof(zlens_asura[0]); i++) {
                size_t l = zlens_asura[i];
                areion_pq_asura_siv_encrypt(ct, tag1, asura_key, nonce, zbuf, l, b0, 32U);
                areion_pq_asura_siv_encrypt(ct2, tag2, asura_key, nonce, zbuf, l + 1U, b0, 32U);
                check_true("AsuraSIV AD trailing-zero distinct tag", memcmp(tag1, tag2, 32U) != 0);

                areion_pq_asura_siv_encrypt(ct, tag1, asura_key, nonce, b0, 32U, zbuf, l);
                areion_pq_asura_siv_encrypt(ct2, tag2, asura_key, nonce, b0, 32U, zbuf, l + 1U);
                check_true("AsuraSIV PT trailing-zero distinct tag", memcmp(tag1, tag2, 32U) != 0);
            }
        }

        /* Invariant 3: Every key/subkey/tweak/nonce byte slot is active and secret */
        {
            uint8_t ref_short_ct[19], ref_short_tag[32], mut_short_ct[19];
            uint8_t ref_long_ct[160], ref_long_tag[32], mut_long_ct[160];
            uint8_t mut_key[64], mut_nonce[32], mut_pk16[16], mut_pk32[32], mut_twk[16];
            uint8_t ref_f128[16], mut_f128[16], ref_f256[32], mut_f256[32];
            uint8_t ref_wc[32], ref_ww[352], mut_wc[32], mut_ww[352];

            areion_pq_asura_siv_encrypt(ref_short_ct, ref_short_tag, asura_key, nonce, b0, 32U, in_a, 19U);
            areion_pq_asura_siv_encrypt(ref_long_ct, ref_long_tag, asura_key, nonce, b0, 32U, in_a, 160U);

            for (i = 0U; i < 32U; i++) {
                /* K_mac slot i */
                memcpy(mut_key, asura_key, 64U);
                mut_key[i] ^= 0x01U;
                areion_pq_asura_siv_encrypt(mut_short_ct, tag2, mut_key, nonce, b0, 32U, in_a, 19U);
                check_true("AsuraSIV K_mac byte slot active (short)", memcmp(ref_short_tag, tag2, 32U) != 0);
                areion_pq_asura_siv_encrypt(mut_long_ct, tag2, mut_key, nonce, b0, 32U, in_a, 160U);
                check_true("AsuraSIV K_mac byte slot active (long)", memcmp(ref_long_tag, tag2, 32U) != 0);

                /* K_enc slot 32+i */
                memcpy(mut_key, asura_key, 64U);
                mut_key[32U + i] ^= 0x01U;
                areion_pq_asura_siv_encrypt(mut_short_ct, tag2, mut_key, nonce, b0, 32U, in_a, 19U);
                check_true("AsuraSIV K_enc byte slot active (short)", memcmp(ref_short_ct, mut_short_ct, 19U) != 0);
                areion_pq_asura_siv_encrypt(mut_long_ct, tag2, mut_key, nonce, b0, 32U, in_a, 160U);
                check_true("AsuraSIV K_enc byte slot active (long)", memcmp(ref_long_ct, mut_long_ct, 160U) != 0);

                /* Nonce slot i */
                memcpy(mut_nonce, nonce, 32U);
                mut_nonce[i] ^= 0x01U;
                areion_pq_asura_siv_encrypt(mut_long_ct, tag2, asura_key, mut_nonce, b0, 32U, in_a, 160U);
                check_true("AsuraSIV nonce byte slot active",
                           memcmp(ref_long_tag, tag2, 32U) != 0 && memcmp(ref_long_ct, mut_long_ct, 160U) != 0);
            }

            areion_pq_slh_f_asura128(ref_f128, pk16, adrs, in_a);
            for (i = 0U; i < 16U; i++) {
                memcpy(mut_pk16, pk16, 16U);
                mut_pk16[i] ^= 0x01U;
                areion_pq_slh_f_asura128(mut_f128, mut_pk16, adrs, in_a);
                check_true("SLHFAsura128 pk_seed byte slot active", memcmp(ref_f128, mut_f128, 16U) != 0);
            }

            areion_pq_slh_f_asura256(ref_f256, pk32, adrs, in_a);
            for (i = 0U; i < 32U; i++) {
                memcpy(mut_pk32, pk32, 32U);
                mut_pk32[i] ^= 0x01U;
                areion_pq_slh_f_asura256(mut_f256, mut_pk32, adrs, in_a);
                check_true("SLHFAsura256 pk_seed byte slot active", memcmp(ref_f256, mut_f256, 32U) != 0);
            }

            areion_pq_extract_witness_asura256(ref_wc, ref_ww, in_a, pk32, tweak16);
            for (i = 0U; i < 32U; i++) {
                memcpy(mut_pk32, pk32, 32U);
                mut_pk32[i] ^= 0x01U;
                areion_pq_extract_witness_asura256(mut_wc, mut_ww, in_a, mut_pk32, tweak16);
                check_true("ExtractWitnessAsura256 key byte slot active",
                           memcmp(ref_wc, mut_wc, 32U) != 0 && memcmp(ref_ww, mut_ww, 352U) != 0);
                /* Negative control: wrong key cannot verify reference witness */
                check_true("VerifyWitnessAsura256 wrong-key negative control",
                           areion_pq_verify_witness_asura256(in_a, ref_wc, mut_pk32, tweak16, ref_ww) == 0);
            }
            for (i = 0U; i < 16U; i++) {
                memcpy(mut_twk, tweak16, 16U);
                mut_twk[i] ^= 0x01U;
                areion_pq_extract_witness_asura256(mut_wc, mut_ww, in_a, pk32, mut_twk);
                check_true("ExtractWitnessAsura256 tweak byte slot active",
                           memcmp(ref_wc, mut_wc, 32U) != 0 && memcmp(ref_ww, mut_ww, 352U) != 0);
            }
        }
    }
}

/* =========================================================================
 * 4. FAEST-Areion & SLH-DSA-Areion Sign/Verify + Negative Tamper + Wrappers
 * ========================================================================= */

static void test_signatures_and_wrappers(int run_slow_s_variants) {
    uint8_t seed32[32], seed48[48], seed64[64], seed96[96];
    uint8_t opt16[16], opt32[32], msg[29];
    uint8_t pk48[48], sk64[64], pk64[64], sk96[96], pk32[32], sk128[128];
    static uint8_t sig_buf[50000];
    static uint8_t sm_buf[50100];
    static uint8_t open_buf[50100];
    unsigned long long smlen = 0ULL, mlen_out = 0ULL;
    size_t pq_siglen = 0U, pq_smlen = 0U, pq_mlen = 0U;

    fill_pattern(seed32, sizeof(seed32), 0xA0U);
    fill_pattern(seed48, sizeof(seed48), 0xA1U);
    fill_pattern(seed64, sizeof(seed64), 0xA2U);
    fill_pattern(seed96, sizeof(seed96), 0xA3U);
    fill_pattern(opt16, sizeof(opt16), 0xA4U);
    fill_pattern(opt32, sizeof(opt32), 0xA5U);
    fill_pattern(msg, sizeof(msg), 0xA6U);

    /* 4a. FAEST-128f + SUPERCOP + PQClean + Tamper checks */
    areion_pq_faest_keygen128f(pk48, sk64, seed32);
    areion_pq_faest_sign128f(sig_buf, sk64, msg, sizeof(msg), NULL);
    check_true("FAEST-128f verify valid (opt_rand=NULL)", areion_pq_faest_verify128f(pk48, msg, sizeof(msg), sig_buf) == 1);
    areion_pq_faest_sign128f(sig_buf, sk64, msg, sizeof(msg), opt16);
    check_true("FAEST-128f verify valid", areion_pq_faest_verify128f(pk48, msg, sizeof(msg), sig_buf) == 1);
    msg[0] ^= 0x01U;
    check_true("FAEST-128f rejects tampered msg", areion_pq_faest_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    msg[0] ^= 0x01U;
    pk48[20] ^= 0x01U;
    check_true("FAEST-128f rejects tampered pk", areion_pq_faest_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    pk48[20] ^= 0x01U;
    sig_buf[0] ^= 0x01U;
    check_true("FAEST-128f rejects tampered salt", areion_pq_faest_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[0] ^= 0x01U;
    sig_buf[200] ^= 0x01U;
    check_true("FAEST-128f rejects tampered witness", areion_pq_faest_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[200] ^= 0x01U;
    sig_buf[AREION_PQ_FAEST128F_SIG_SIZE - 1] ^= 0x01U;
    check_true("FAEST-128f rejects tampered com_delta", areion_pq_faest_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[AREION_PQ_FAEST128F_SIG_SIZE - 1] ^= 0x01U;

    g_failures += supercop_faest128f_keypair(pk48, sk64);
    g_failures += supercop_faest128f_sign(sm_buf, &smlen, msg, sizeof(msg), sk64);
    check_true("SUPERCOP faest128f open", supercop_faest128f_open(open_buf, &mlen_out, sm_buf, smlen, pk48) == 0);
    check_true("SUPERCOP faest128f mlen", mlen_out == sizeof(msg));
    check_bytes_eq("SUPERCOP faest128f msg", open_buf, msg, sizeof(msg));

    check_true("PQClean faest128f version",
               strcmp(PQCLEAN_FAESTAREION128F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean faest-areion-128f version alias",
               strcmp(PQCLEAN_FAEST_AREION_128F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean faest256f version",
               strcmp(PQCLEAN_FAESTAREION256F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean faest-areion-256f version alias",
               strcmp(PQCLEAN_FAEST_AREION_256F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean slhdsa128f version",
               strcmp(PQCLEAN_SLHDSAAREION128F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean slh-dsa-areion-128f version alias",
               strcmp(PQCLEAN_SLH_DSA_AREION_128F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean slhdsa256f version",
               strcmp(PQCLEAN_SLHDSAAREION256F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean slh-dsa-areion-256f version alias",
               strcmp(PQCLEAN_SLH_DSA_AREION_256F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    g_failures += PQCLEAN_FAESTAREION128F_CLEAN_crypto_sign_keypair(pk48, sk64);
    g_failures += PQCLEAN_FAESTAREION128F_CLEAN_crypto_sign_signature(sig_buf, &pq_siglen, msg, sizeof(msg), sk64);
    check_true("PQClean faest-128f verify",
               PQCLEAN_FAESTAREION128F_CLEAN_crypto_sign_verify(sig_buf, pq_siglen, msg, sizeof(msg), pk48) == 0);
    g_failures += PQCLEAN_FAESTAREION128F_CLEAN_crypto_sign(sm_buf, &pq_smlen, msg, sizeof(msg), sk64);
    check_true("PQClean faest-128f open",
               PQCLEAN_FAESTAREION128F_CLEAN_crypto_sign_open(open_buf, &pq_mlen, sm_buf, pq_smlen, pk48) == 0);

    /* 4b. FAEST-256f + PQClean + Tamper checks */
    areion_pq_faest_keygen256f(pk64, sk96, seed64);
    areion_pq_faest_sign256f(sig_buf, sk96, msg, sizeof(msg), opt32);
    check_true("FAEST-256f verify valid", areion_pq_faest_verify256f(pk64, msg, sizeof(msg), sig_buf) == 1);
    sig_buf[500] ^= 0x04U;
    check_true("FAEST-256f rejects tampered sig", areion_pq_faest_verify256f(pk64, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[500] ^= 0x04U;
    check_true("PQClean faest-256f verify",
               PQCLEAN_FAESTAREION256F_CLEAN_crypto_sign_verify(
                   sig_buf, AREION_PQ_FAEST256F_SIG_SIZE, msg, sizeof(msg), pk64) == 0);

    /* 4c. FAEST-EM2-256f + Tamper checks */
    areion_pq_faest_em2_keygen256f(pk64, sk96, seed64);
    areion_pq_faest_em2_sign256f(sig_buf, sk96, msg, sizeof(msg), opt32);
    check_true("FAEST-EM2-256f verify valid", areion_pq_faest_em2_verify256f(pk64, msg, sizeof(msg), sig_buf) == 1);
    sig_buf[400] ^= 0x02U;
    check_true("FAEST-EM2-256f rejects tampered sig", areion_pq_faest_em2_verify256f(pk64, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[400] ^= 0x02U;

    /* 4d. SLH-DSA-128f + SUPERCOP + PQClean + Tamper checks */
    areion_pq_slhdsa_keygen128f(pk32, sk64, seed48);
    areion_pq_slhdsa_sign128f(sig_buf, sk64, msg, sizeof(msg), NULL);
    check_true("SLH-DSA-128f verify valid (opt_rand=NULL)", areion_pq_slhdsa_verify128f(pk32, msg, sizeof(msg), sig_buf) == 1);
    areion_pq_slhdsa_sign128f(sig_buf, sk64, msg, sizeof(msg), opt16);
    check_true("SLH-DSA-128f verify valid", areion_pq_slhdsa_verify128f(pk32, msg, sizeof(msg), sig_buf) == 1);
    sig_buf[100] ^= 0x01U;
    check_true("SLH-DSA-128f rejects tampered FORS", areion_pq_slhdsa_verify128f(pk32, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[100] ^= 0x01U;
    sig_buf[AREION_PQ_SLHDSA128F_SIG_SIZE - 10] ^= 0x01U;
    check_true("SLH-DSA-128f rejects tampered HT", areion_pq_slhdsa_verify128f(pk32, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[AREION_PQ_SLHDSA128F_SIG_SIZE - 10] ^= 0x01U;
    check_true("PQClean slh-dsa-128f verify",
               PQCLEAN_SLHDSAAREION128F_CLEAN_crypto_sign_verify(
                   sig_buf, AREION_PQ_SLHDSA128F_SIG_SIZE, msg, sizeof(msg), pk32) == 0);

    /* 4e. SLH-DSA-256f & SLH-DSA-TEM-256f + PQClean + Tamper checks */
    areion_pq_slhdsa_keygen256f(pk64, sk128, seed96);
    areion_pq_slhdsa_sign256f(sig_buf, sk128, msg, sizeof(msg), opt32);
    check_true("SLH-DSA-256f verify valid", areion_pq_slhdsa_verify256f(pk64, msg, sizeof(msg), sig_buf) == 1);
    sig_buf[1024] ^= 0x08U;
    check_true("SLH-DSA-256f rejects tampered sig", areion_pq_slhdsa_verify256f(pk64, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[1024] ^= 0x08U;
    check_true("PQClean slh-dsa-256f verify",
               PQCLEAN_SLHDSAAREION256F_CLEAN_crypto_sign_verify(
                   sig_buf, AREION_PQ_SLHDSA256F_SIG_SIZE, msg, sizeof(msg), pk64) == 0);

    areion_pq_slhdsa_tem_keygen256f(pk64, sk128, seed96);
    areion_pq_slhdsa_tem_sign256f(sig_buf, sk128, msg, sizeof(msg), opt32);
    check_true("SLH-DSA-TEM-256f verify valid", areion_pq_slhdsa_tem_verify256f(pk64, msg, sizeof(msg), sig_buf) == 1);
    sig_buf[2048] ^= 0x10U;
    check_true("SLH-DSA-TEM-256f rejects tampered sig", areion_pq_slhdsa_tem_verify256f(pk64, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[2048] ^= 0x10U;

    /* 4f. SUPERCOP AEAD wrapper check */
    {
        uint8_t aead_k[128], aead_npub[32], aead_ad[24], aead_ct[64], aead_dec[64];
        unsigned long long clen = 0ULL, dlen = 0ULL;
        fill_pattern(aead_k, sizeof(aead_k), 0xB0U);
        fill_pattern(aead_npub, sizeof(aead_npub), 0xB1U);
        fill_pattern(aead_ad, sizeof(aead_ad), 0xB2U);
        g_failures += supercop_tem2_siv512_encrypt(
            aead_ct, &clen, msg, sizeof(msg), aead_ad, sizeof(aead_ad), NULL, aead_npub, aead_k);
        check_true("SUPERCOP AEAD decrypt",
                   supercop_tem2_siv512_decrypt(aead_dec, &dlen, NULL, aead_ct, clen, aead_ad, sizeof(aead_ad), aead_npub, aead_k) == 0);
        check_bytes_eq("SUPERCOP AEAD msg", aead_dec, msg, sizeof(msg));
        aead_ct[0] ^= 0x01U;
        check_true("SUPERCOP AEAD tamper reject",
                   supercop_tem2_siv512_decrypt(aead_dec, &dlen, NULL, aead_ct, clen, aead_ad, sizeof(aead_ad), aead_npub, aead_k) == -1);
    }

    /* 4g. FAEST-ASURA-128f & FAEST-ASURA-256f + SUPERCOP + PQClean + Tamper checks */
    areion_pq_faest_keygen_asura_128f(pk48, sk64, seed32);
    areion_pq_faest_sign_asura_128f(sig_buf, sk64, msg, sizeof(msg), NULL);
    check_true("FAEST-ASURA-128f verify valid (opt_rand=NULL)",
               areion_pq_faest_verify_asura_128f(pk48, msg, sizeof(msg), sig_buf) == 1);
    areion_pq_faest_asura_sign128f(sig_buf, sk64, msg, sizeof(msg), opt16);
    check_true("FAEST-ASURA-128f verify valid",
               areion_pq_faest_asura_verify128f(pk48, msg, sizeof(msg), sig_buf) == 1);
    msg[0] ^= 0x01U;
    check_true("FAEST-ASURA-128f rejects tampered msg",
               areion_pq_faest_asura_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    msg[0] ^= 0x01U;
    pk48[20] ^= 0x01U;
    check_true("FAEST-ASURA-128f rejects tampered pk",
               areion_pq_faest_asura_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    pk48[20] ^= 0x01U;
    sig_buf[0] ^= 0x01U;
    check_true("FAEST-ASURA-128f rejects tampered salt",
               areion_pq_faest_asura_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[0] ^= 0x01U;
    sig_buf[200] ^= 0x01U;
    check_true("FAEST-ASURA-128f rejects tampered witness",
               areion_pq_faest_asura_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[200] ^= 0x01U;
    sig_buf[AREION_PQ_FAEST_ASURA128F_SIG_SIZE - 1] ^= 0x01U;
    check_true("FAEST-ASURA-128f rejects tampered delta",
               areion_pq_faest_asura_verify128f(pk48, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[AREION_PQ_FAEST_ASURA128F_SIG_SIZE - 1] ^= 0x01U;

    g_failures += supercop_faest_asura128f_keypair(pk48, sk64);
    g_failures += supercop_faest_asura128f_sign(sm_buf, &smlen, msg, sizeof(msg), sk64);
    check_true("SUPERCOP faest_asura128f open",
               supercop_faest_asura128f_open(open_buf, &mlen_out, sm_buf, smlen, pk48) == 0);
    check_bytes_eq("SUPERCOP faest_asura128f msg", open_buf, msg, sizeof(msg));

    check_true("PQClean faestasura128f version",
               strcmp(PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean faest-asura-128f version alias",
               strcmp(PQCLEAN_FAEST_ASURA_128F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean faestasura256f version",
               strcmp(PQCLEAN_FAESTASURA256F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean faest-asura-256f version alias",
               strcmp(PQCLEAN_FAEST_ASURA_256F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean slhdsaasura128f version",
               strcmp(PQCLEAN_SLHDSAASURA128F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean slh-dsa-asura-128f version alias",
               strcmp(PQCLEAN_SLH_DSA_ASURA_128F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean slhdsaasura256f version",
               strcmp(PQCLEAN_SLHDSAASURA256F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);
    check_true("PQClean slh-dsa-asura-256f version alias",
               strcmp(PQCLEAN_SLH_DSA_ASURA_256F_CLEAN_CRYPTO_VERSION, AREION_PQ_VERSION) == 0);

    g_failures += PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_keypair(pk48, sk64);
    g_failures += PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_signature(sig_buf, &pq_siglen, msg, sizeof(msg), sk64);
    check_true("PQClean faest-asura-128f verify",
               PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_verify(sig_buf, pq_siglen, msg, sizeof(msg), pk48) == 0);
    g_failures += PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign(sm_buf, &pq_smlen, msg, sizeof(msg), sk64);
    check_true("PQClean faest-asura-128f open",
               PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_open(open_buf, &pq_mlen, sm_buf, pq_smlen, pk48) == 0);

    areion_pq_faest_keygen_asura_256f(pk64, sk96, seed64);
    areion_pq_faest_sign_asura_256f(sig_buf, sk96, msg, sizeof(msg), opt32);
    check_true("FAEST-ASURA-256f verify valid",
               areion_pq_faest_verify_asura_256f(pk64, msg, sizeof(msg), sig_buf) == 1);
    sig_buf[500] ^= 0x04U;
    check_true("FAEST-ASURA-256f rejects tampered sig",
               areion_pq_faest_asura_verify256f(pk64, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[500] ^= 0x04U;
    check_true("PQClean faest-asura-256f verify",
               PQCLEAN_FAESTASURA256F_CLEAN_crypto_sign_verify(
                   sig_buf, AREION_PQ_FAEST_ASURA256F_SIG_SIZE, msg, sizeof(msg), pk64) == 0);

    /* 4h. SLH-DSA-ASURA-128f & SLH-DSA-ASURA-256f + SUPERCOP + PQClean + Tamper checks */
    areion_pq_slhdsa_asura_keygen128f(pk32, sk64, seed48);
    areion_pq_slhdsa_asura_sign128f(sig_buf, sk64, msg, sizeof(msg), NULL);
    check_true("SLH-DSA-ASURA-128f verify valid (opt_rand=NULL)",
               areion_pq_slhdsa_asura_verify128f(pk32, msg, sizeof(msg), sig_buf) == 1);
    areion_pq_slhdsa_asura_sign128f(sig_buf, sk64, msg, sizeof(msg), opt16);
    check_true("SLH-DSA-ASURA-128f verify valid",
               areion_pq_slhdsa_asura_verify128f(pk32, msg, sizeof(msg), sig_buf) == 1);
    sig_buf[100] ^= 0x01U;
    check_true("SLH-DSA-ASURA-128f rejects tampered FORS",
               areion_pq_slhdsa_asura_verify128f(pk32, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[100] ^= 0x01U;
    sig_buf[AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE - 10] ^= 0x01U;
    check_true("SLH-DSA-ASURA-128f rejects tampered HT",
               areion_pq_slhdsa_asura_verify128f(pk32, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE - 10] ^= 0x01U;
    check_true("PQClean slh-dsa-asura-128f verify",
               PQCLEAN_SLHDSAASURA128F_CLEAN_crypto_sign_verify(
                   sig_buf, AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE, msg, sizeof(msg), pk32) == 0);

    areion_pq_slhdsa_asura_keygen256f(pk64, sk128, seed96);
    areion_pq_slhdsa_asura_sign256f(sig_buf, sk128, msg, sizeof(msg), opt32);
    check_true("SLH-DSA-ASURA-256f verify valid",
               areion_pq_slhdsa_asura_verify256f(pk64, msg, sizeof(msg), sig_buf) == 1);
    sig_buf[1024] ^= 0x08U;
    check_true("SLH-DSA-ASURA-256f rejects tampered sig",
               areion_pq_slhdsa_asura_verify256f(pk64, msg, sizeof(msg), sig_buf) == 0);
    sig_buf[1024] ^= 0x08U;
    check_true("PQClean slh-dsa-asura-256f verify",
               PQCLEAN_SLHDSAASURA256F_CLEAN_crypto_sign_verify(
                   sig_buf, AREION_PQ_SLHDSA_ASURA256F_SIG_SIZE, msg, sizeof(msg), pk64) == 0);

    /* 4i. SUPERCOP ASURA-SIV256 AEAD wrapper check */
    {
        uint8_t aead_k[64], aead_npub[32], aead_ad[24], aead_ct[64], aead_dec[64];
        unsigned long long clen = 0ULL, dlen = 0ULL;
        fill_pattern(aead_k, sizeof(aead_k), 0xB3U);
        fill_pattern(aead_npub, sizeof(aead_npub), 0xB4U);
        fill_pattern(aead_ad, sizeof(aead_ad), 0xB5U);
        g_failures += supercop_asura_siv256_encrypt(
            aead_ct, &clen, msg, sizeof(msg), aead_ad, sizeof(aead_ad), NULL, aead_npub, aead_k);
        check_true("SUPERCOP ASURA-SIV256 decrypt",
                   supercop_asura_siv256_decrypt(aead_dec, &dlen, NULL, aead_ct, clen, aead_ad, sizeof(aead_ad), aead_npub, aead_k) == 0);
        check_bytes_eq("SUPERCOP ASURA-SIV256 msg", aead_dec, msg, sizeof(msg));
        aead_ct[0] ^= 0x01U;
        check_true("SUPERCOP ASURA-SIV256 tamper reject",
                   supercop_asura_siv256_decrypt(aead_dec, &dlen, NULL, aead_ct, clen, aead_ad, sizeof(aead_ad), aead_npub, aead_k) == -1);
    }

    if (run_slow_s_variants) {
        /* FAEST-128s, FAEST-256s, FAEST-EM2-256s, SLH-DSA-128s, SLH-DSA-256s */
        g_failures += supercop_faest128s_seed_keypair(pk48, sk64, seed32);
        areion_pq_faest_sign128s(sig_buf, sk64, msg, sizeof(msg), opt16);
        check_true("FAEST-128s verify valid", areion_pq_faest_verify128s(pk48, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("FAEST-128s rejects tampered sig", areion_pq_faest_verify128s(pk48, msg, sizeof(msg), sig_buf) == 0);

        g_failures += supercop_faest256s_seed_keypair(pk64, sk96, seed64);
        areion_pq_faest_sign256s(sig_buf, sk96, msg, sizeof(msg), opt32);
        check_true("FAEST-256s verify valid", areion_pq_faest_verify256s(pk64, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("FAEST-256s rejects tampered sig", areion_pq_faest_verify256s(pk64, msg, sizeof(msg), sig_buf) == 0);

        g_failures += supercop_faest_em2_256s_seed_keypair(pk64, sk96, seed64);
        areion_pq_faest_em2_sign256s(sig_buf, sk96, msg, sizeof(msg), opt32);
        check_true("FAEST-EM2-256s verify valid", areion_pq_faest_em2_verify256s(pk64, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("FAEST-EM2-256s rejects tampered sig", areion_pq_faest_em2_verify256s(pk64, msg, sizeof(msg), sig_buf) == 0);

        g_failures += supercop_slhdsa128s_seed_keypair(pk32, sk64, seed48);
        areion_pq_slhdsa_sign128s(sig_buf, sk64, msg, sizeof(msg), opt16);
        check_true("SLH-DSA-128s verify valid", areion_pq_slhdsa_verify128s(pk32, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("SLH-DSA-128s rejects tampered sig", areion_pq_slhdsa_verify128s(pk32, msg, sizeof(msg), sig_buf) == 0);

        g_failures += supercop_slhdsa256s_seed_keypair(pk64, sk128, seed96);
        areion_pq_slhdsa_sign256s(sig_buf, sk128, msg, sizeof(msg), opt32);
        check_true("SLH-DSA-256s verify valid", areion_pq_slhdsa_verify256s(pk64, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("SLH-DSA-256s rejects tampered sig", areion_pq_slhdsa_verify256s(pk64, msg, sizeof(msg), sig_buf) == 0);

        g_failures += supercop_faest_asura128s_seed_keypair(pk48, sk64, seed32);
        areion_pq_faest_sign_asura_128s(sig_buf, sk64, msg, sizeof(msg), opt16);
        check_true("FAEST-ASURA-128s verify valid",
                   areion_pq_faest_verify_asura_128s(pk48, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("FAEST-ASURA-128s rejects tampered sig",
                   areion_pq_faest_asura_verify128s(pk48, msg, sizeof(msg), sig_buf) == 0);

        g_failures += supercop_faest_asura256s_seed_keypair(pk64, sk96, seed64);
        areion_pq_faest_sign_asura_256s(sig_buf, sk96, msg, sizeof(msg), opt32);
        check_true("FAEST-ASURA-256s verify valid",
                   areion_pq_faest_verify_asura_256s(pk64, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("FAEST-ASURA-256s rejects tampered sig",
                   areion_pq_faest_asura_verify256s(pk64, msg, sizeof(msg), sig_buf) == 0);

        g_failures += supercop_slhdsa_asura128s_seed_keypair(pk32, sk64, seed48);
        areion_pq_slhdsa_asura_sign128s(sig_buf, sk64, msg, sizeof(msg), opt16);
        check_true("SLH-DSA-ASURA-128s verify valid",
                   areion_pq_slhdsa_asura_verify128s(pk32, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("SLH-DSA-ASURA-128s rejects tampered sig",
                   areion_pq_slhdsa_asura_verify128s(pk32, msg, sizeof(msg), sig_buf) == 0);

        g_failures += supercop_slhdsa_asura256s_seed_keypair(pk64, sk128, seed96);
        areion_pq_slhdsa_asura_sign256s(sig_buf, sk128, msg, sizeof(msg), opt32);
        check_true("SLH-DSA-ASURA-256s verify valid",
                   areion_pq_slhdsa_asura_verify256s(pk64, msg, sizeof(msg), sig_buf) == 1);
        sig_buf[128] ^= 0x01U;
        check_true("SLH-DSA-ASURA-256s rejects tampered sig",
                   areion_pq_slhdsa_asura_verify256s(pk64, msg, sizeof(msg), sig_buf) == 0);
    } else {
        /* Fast keygen + negative verify check on s-variants */
        volatile unsigned long long short_len = 16ULL;
        g_failures += supercop_faest128s_keypair(pk48, sk64);
        g_failures += supercop_faest256s_keypair(pk64, sk96);
        g_failures += supercop_faest_em2_256s_keypair(pk64, sk96);
        g_failures += supercop_faest_asura128s_keypair(pk48, sk64);
        g_failures += supercop_faest_asura256s_keypair(pk64, sk96);
        g_failures += supercop_faest_asura256f_keypair(pk64, sk96);
        check_true("SUPERCOP slhdsa128s reject short sig",
                   supercop_slhdsa128s_verify(sig_buf, short_len, msg, sizeof(msg), pk32) == -1);
        check_true("SUPERCOP slhdsa256s reject short sig",
                   supercop_slhdsa256s_verify(sig_buf, short_len, msg, sizeof(msg), pk64) == -1);
        check_true("SUPERCOP slhdsa_asura128s reject short sig",
                   supercop_slhdsa_asura128s_verify(sig_buf, short_len, msg, sizeof(msg), pk32) == -1);
        check_true("SUPERCOP slhdsa_asura256s reject short sig",
                   supercop_slhdsa_asura256s_verify(sig_buf, short_len, msg, sizeof(msg), pk64) == -1);
        g_failures += supercop_faest_em2_256f_keypair(pk64, sk96);
        g_failures += supercop_slhdsa128f_keypair(pk32, sk64);
        g_failures += supercop_slhdsa256f_keypair(pk64, sk128);
        g_failures += supercop_slhdsa_asura128f_keypair(pk32, sk64);
        g_failures += supercop_slhdsa_asura256f_keypair(pk64, sk128);
        g_failures += PQCLEAN_FAESTAREION256F_CLEAN_crypto_sign_keypair(pk64, sk96);
        g_failures += PQCLEAN_SLHDSAAREION128F_CLEAN_crypto_sign_keypair(pk32, sk64);
        g_failures += PQCLEAN_SLHDSAAREION256F_CLEAN_crypto_sign_keypair(pk64, sk128);
        g_failures += PQCLEAN_FAESTASURA256F_CLEAN_crypto_sign_keypair(pk64, sk96);
        g_failures += PQCLEAN_SLHDSAASURA128F_CLEAN_crypto_sign_keypair(pk32, sk64);
        g_failures += PQCLEAN_SLHDSAASURA256F_CLEAN_crypto_sign_keypair(pk64, sk128);
    }
}

/* =========================================================================
 * 5. Cross-Tier & Cross-Language KAT Dumper + Pairwise Tier Matrix
 * ========================================================================= */

#define AREION_PQ_MAX_KAT_ENTRIES 192U

typedef struct {
    char name[40];
    uint8_t digest[64];
} pq_kat_entry_t;

typedef struct {
    const char *tier_name;
    areion_pq_tier_t tier_code;
    pq_kat_entry_t entries[AREION_PQ_MAX_KAT_ENTRIES];
    size_t count;
} pq_tier_kat_set_t;

static pq_tier_kat_set_t g_tier_kats[6];
static pq_tier_kat_set_t *g_kat_capture = NULL;

static void record_kat(const char *name, const uint8_t *buf, size_t len) {
    if (g_kat_capture != NULL) {
        if (g_kat_capture->count < AREION_PQ_MAX_KAT_ENTRIES) {
            pq_kat_entry_t *e = &g_kat_capture->entries[g_kat_capture->count++];
            size_t nlen = strlen(name);
            if (nlen >= sizeof(e->name)) {
                nlen = sizeof(e->name) - 1U;
            }
            memcpy(e->name, name, nlen);
            e->name[nlen] = '\0';
            areion_pq_kdf_expand(e->digest, 64U, buf, len, (const uint8_t *)name, nlen);
        }
    } else {
        size_t i;
        printf("%s=", name);
        for (i = 0U; i < len; i++) {
            printf("%02x", buf[i]);
        }
        printf("\n");
    }
}

static void record_kat_bool(const char *name, int ok) {
    uint8_t b = (ok != 0) ? 1U : 0U;
    record_kat(name, &b, 1U);
}

static int dump_kat_for_tier(const char *tier_arg, int include_s_variants) {
    static uint8_t sig_buf[50000];
    uint8_t gf256_tbl[256 * 5];
    uint8_t a16[16], b16[16], chi16[16], out16[16];
    uint8_t poly_a[4][16], poly_b[4][16];
    uint8_t a32[32], b32[32], k32[32], out32[32];
    uint8_t m32[32], k1_32[32], k2_32[32], c256[32], w256[288], wem2[576];
    uint8_t seed32[32], opt32[32], seed64[64], opt16[16], msg33[33];
    uint8_t pk48[48], sk64[64], pk64[64], sk96[96];
    uint8_t pk_seed16[16], sk_seed16[16], m1_16[16], m2_16[16];
    uint8_t pk_seed32[32], sk_seed32[32], adrs32[32], m1_32[32], m2_32[32];
    uint8_t kpub128[64], ksk128[64], kpub256[64], ksk256[64];
    uint8_t adrs4[4][32], prf4[4][32];
    uint8_t blks16[5][16], blks32[5][32];
    uint8_t slh_seed48[48], slh_seed96[96], slh_pk32[32], slh_sk64[64], slh_pk64[64], slh_sk128[128];
    uint8_t kdf_sec[48], kdf_ctx[29], kdf_out[300];
    uint8_t siv_key[128], siv_nonce[32], siv_ad[300], siv_pt[333], siv_ct[333], siv_dec[333], siv_tag[32];
    uint8_t hpke_shared[32], hpke_info[25], hpke_ad[37], hpke_pt[145], hpke_ct[145], hpke_dec[145];
    uint8_t dem_key[128], base_nonce[32];
    size_t i;

    if (tier_arg != NULL) {
        if (areion_pq_set_tier(tier_arg) != 0) {
            return 2;
        }
    }

    /* 1. Finite field & witness primitives */
    for (i = 0U; i < 256U; i++) {
        uint8_t a = (uint8_t)i;
        uint8_t b = (uint8_t)((i * 17U + 3U) & 0xFFU);
        gf256_tbl[i * 5U + 0U] = areion_pq_gf256_mul(a, b);
        gf256_tbl[i * 5U + 1U] = areion_pq_gf256_sq(a);
        gf256_tbl[i * 5U + 2U] = areion_pq_gf256_inv(a);
        gf256_tbl[i * 5U + 3U] = areion_pq_gf256_affine(a);
        gf256_tbl[i * 5U + 4U] = areion_pq_gf256_affine_inv(a);
    }
    record_kat("GF256Table", gf256_tbl, sizeof(gf256_tbl));

    fill_pattern(a16, 16U, 0x01U);
    fill_pattern(b16, 16U, 0x02U);
    areion_pq_gf128_mul(out16, a16, b16);
    record_kat("GF128Mul", out16, 16U);

    for (i = 0U; i < 4U; i++) {
        fill_pattern(poly_a[i], 16U, (uint8_t)(0x03U + i));
        fill_pattern(poly_b[i], 16U, (uint8_t)(0x07U + i));
    }
    fill_pattern(chi16, 16U, 0x0BU);
    areion_pq_gf128_polymac(out16, &poly_a[0][0], &poly_b[0][0], 4U, chi16);
    record_kat("GF128PolyMAC", out16, 16U);

    fill_pattern(a32, 32U, 0x0CU);
    fill_pattern(b32, 32U, 0x0DU);
    areion_pq_gf256_field_mul(out32, a32, b32);
    record_kat("GF256FieldMul", out32, 32U);

    fill_pattern(a32, 32U, 0x0EU);
    fill_pattern(b32, 32U, 0x0FU);
    areion_pq_mul_ortho256(out32, a32, b32);
    record_kat("MulOrtho256", out32, 32U);

    fill_pattern(k32, 32U, 0x10U);
    areion_pq_ortho_sigma256(out32, k32);
    record_kat("OrthoSigma256", out32, 32U);

    fill_pattern(m32, 32U, 0x11U);
    fill_pattern(k1_32, 32U, 0x12U);
    fill_pattern(k2_32, 32U, 0x13U);
    areion_pq_extract_witness256(c256, w256, m32, k1_32, k2_32);
    record_kat("ExtractWitness256_C", c256, 32U);
    record_kat("ExtractWitness256_W", w256, 288U);
    record_kat_bool("VerifyWitness256", areion_pq_verify_witness256(m32, c256, k1_32, k2_32, w256));

    fill_pattern(m32, 32U, 0x14U);
    fill_pattern(k1_32, 32U, 0x15U);
    fill_pattern(k2_32, 32U, 0x16U);
    areion_pq_extract_witness256_p2(c256, w256, m32, k1_32, k2_32);
    record_kat("ExtractWitness256P2_C", c256, 32U);
    record_kat("ExtractWitness256P2_W", w256, 288U);
    record_kat_bool("VerifyWitness256P2", areion_pq_verify_witness256_p2(m32, c256, k1_32, k2_32, w256));

    fill_pattern(m32, 32U, 0x17U);
    fill_pattern(k1_32, 32U, 0x18U);
    fill_pattern(k2_32, 32U, 0x19U);
    areion_pq_extract_witness_em2_256(c256, wem2, m32, k1_32, k2_32);
    record_kat("ExtractWitnessEM2_256_C", c256, 32U);
    record_kat("ExtractWitnessEM2_256_W", wem2, 576U);
    record_kat_bool("VerifyWitnessEM2_256", areion_pq_verify_witness_em2_256(m32, c256, k1_32, k2_32, wem2));

    /* 2. Track 1: FAEST-Areion */
    if (include_s_variants) {
        fill_pattern(seed32, 32U, 0x20U);
        fill_pattern(msg33, 33U, 0x21U);
        fill_pattern(opt16, 16U, 0x22U);
        areion_pq_faest_keygen128s(pk48, sk64, seed32);
        areion_pq_faest_sign128s(sig_buf, sk64, msg33, 33U, opt16);
        record_kat("FAEST128s_PK", pk48, 48U);
        record_kat("FAEST128s_SK", sk64, 64U);
        record_kat("FAEST128s_Sig", sig_buf, AREION_PQ_FAEST128S_SIG_SIZE);
        record_kat_bool("FAEST128s_Verify", areion_pq_faest_verify128s(pk48, msg33, 33U, sig_buf));
    }

    fill_pattern(seed32, 32U, 0x23U);
    fill_pattern(msg33, 33U, 0x24U);
    fill_pattern(opt16, 16U, 0x25U);
    areion_pq_faest_keygen128f(pk48, sk64, seed32);
    areion_pq_faest_sign128f(sig_buf, sk64, msg33, 33U, opt16);
    record_kat("FAEST128f_PK", pk48, 48U);
    record_kat("FAEST128f_SK", sk64, 64U);
    record_kat("FAEST128f_Sig", sig_buf, AREION_PQ_FAEST128F_SIG_SIZE);
    record_kat_bool("FAEST128f_Verify", areion_pq_faest_verify128f(pk48, msg33, 33U, sig_buf));

    if (include_s_variants) {
        fill_pattern(seed64, 64U, 0x26U);
        fill_pattern(msg33, 33U, 0x27U);
        fill_pattern(opt32, 32U, 0x28U);
        areion_pq_faest_keygen256s(pk64, sk96, seed64);
        areion_pq_faest_sign256s(sig_buf, sk96, msg33, 33U, opt32);
        record_kat("FAEST256s_PK", pk64, 64U);
        record_kat("FAEST256s_SK", sk96, 96U);
        record_kat("FAEST256s_Sig", sig_buf, AREION_PQ_FAEST256S_SIG_SIZE);
        record_kat_bool("FAEST256s_Verify", areion_pq_faest_verify256s(pk64, msg33, 33U, sig_buf));
    }

    fill_pattern(seed64, 64U, 0x29U);
    fill_pattern(msg33, 33U, 0x2AU);
    fill_pattern(opt32, 32U, 0x2BU);
    areion_pq_faest_keygen256f(pk64, sk96, seed64);
    areion_pq_faest_sign256f(sig_buf, sk96, msg33, 33U, opt32);
    record_kat("FAEST256f_PK", pk64, 64U);
    record_kat("FAEST256f_SK", sk96, 96U);
    record_kat("FAEST256f_Sig", sig_buf, AREION_PQ_FAEST256F_SIG_SIZE);
    record_kat_bool("FAEST256f_Verify", areion_pq_faest_verify256f(pk64, msg33, 33U, sig_buf));

    if (include_s_variants) {
        fill_pattern(seed64, 64U, 0x2CU);
        fill_pattern(msg33, 33U, 0x2DU);
        fill_pattern(opt32, 32U, 0x2EU);
        areion_pq_faest_em2_keygen256s(pk64, sk96, seed64);
        areion_pq_faest_em2_sign256s(sig_buf, sk96, msg33, 33U, opt32);
        record_kat("FAESTEM2_256s_PK", pk64, 64U);
        record_kat("FAESTEM2_256s_SK", sk96, 96U);
        record_kat("FAESTEM2_256s_Sig", sig_buf, AREION_PQ_FAEST_EM2_256S_SIG_SIZE);
        record_kat_bool("FAESTEM2_256s_Verify", areion_pq_faest_em2_verify256s(pk64, msg33, 33U, sig_buf));
    }

    fill_pattern(seed64, 64U, 0x2FU);
    fill_pattern(msg33, 33U, 0x30U);
    fill_pattern(opt32, 32U, 0x31U);
    areion_pq_faest_em2_keygen256f(pk64, sk96, seed64);
    areion_pq_faest_em2_sign256f(sig_buf, sk96, msg33, 33U, opt32);
    record_kat("FAESTEM2_256f_PK", pk64, 64U);
    record_kat("FAESTEM2_256f_SK", sk96, 96U);
    record_kat("FAESTEM2_256f_Sig", sig_buf, AREION_PQ_FAEST_EM2_256F_SIG_SIZE);
    record_kat_bool("FAESTEM2_256f_Verify", areion_pq_faest_em2_verify256f(pk64, msg33, 33U, sig_buf));

    /* 3. Track 2: SLH-DSA-Areion */
    fill_pattern(pk_seed16, 16U, 0x40U);
    fill_pattern(sk_seed16, 16U, 0x41U);
    areion_pq_slh_expand_seed128(kpub128, ksk128, pk_seed16, sk_seed16);
    record_kat("SLHExpandSeed128_KPub", kpub128, 64U);
    record_kat("SLHExpandSeed128_KSK", ksk128, 64U);

    fill_pattern(pk_seed32, 32U, 0x42U);
    fill_pattern(sk_seed32, 32U, 0x43U);
    areion_pq_slh_expand_seed256(kpub256, ksk256, pk_seed32, sk_seed32);
    record_kat("SLHExpandSeed256_KPub", kpub256, 64U);
    record_kat("SLHExpandSeed256_KSK", ksk256, 64U);

    fill_pattern(adrs32, 32U, 0x44U);
    areion_pq_slh_compact_adrs(out16, adrs32);
    record_kat("SLHCompactADRS", out16, 16U);

    areion_pq_slh_prf128(out16, ksk128, adrs32);
    record_kat("SLHPRF128", out16, 16U);
    areion_pq_slh_prf256(out32, ksk256, adrs32);
    record_kat("SLHPRF256", out32, 32U);

    for (i = 0U; i < 4U; i++) {
        fill_pattern(adrs4[i], 32U, (uint8_t)(0x45U + i));
    }
    areion_pq_slh_prf256x4(prf4, ksk256, adrs4);
    record_kat("SLHPRF256x4", &prf4[0][0], 128U);

    fill_pattern(m1_16, 16U, 0x49U);
    fill_pattern(m1_32, 32U, 0x4AU);
    fill_pattern(m2_16, 16U, 0x4BU);
    fill_pattern(m2_32, 32U, 0x4CU);
    areion_pq_slh_f128(out16, pk_seed16, kpub128, adrs32, m1_16);
    record_kat("SLHF128", out16, 16U);
    areion_pq_slh_f256(out32, kpub256, adrs32, m1_32);
    record_kat("SLHF256", out32, 32U);
    areion_pq_slh_f_tem256(out32, kpub256, adrs32, m1_32);
    record_kat("SLHFTEM256", out32, 32U);
    areion_pq_slh_h128(out16, pk_seed16, kpub128, adrs32, m1_16, m2_16);
    record_kat("SLHH128", out16, 16U);
    areion_pq_slh_h256(out32, kpub256, adrs32, m1_32, m2_32);
    record_kat("SLHH256", out32, 32U);

    for (i = 0U; i < 5U; i++) {
        fill_pattern(blks16[i], 16U, (uint8_t)(0x50U + i));
        fill_pattern(blks32[i], 32U, (uint8_t)(0x55U + i));
    }
    areion_pq_slh_tl128(out16, kpub128, adrs32, &blks16[0][0], 5U);
    record_kat("SLHTl128", out16, 16U);
    areion_pq_slh_tl256(out32, kpub256, adrs32, &blks32[0][0], 5U);
    record_kat("SLHTl256", out32, 32U);

    fill_pattern(slh_seed48, 48U, 0x60U);
    fill_pattern(msg33, 33U, 0x61U);
    fill_pattern(opt16, 16U, 0x62U);
    areion_pq_slhdsa_keygen128f(slh_pk32, slh_sk64, slh_seed48);
    areion_pq_slhdsa_sign128f(sig_buf, slh_sk64, msg33, 33U, opt16);
    record_kat("SLHDSA128f_PK", slh_pk32, 32U);
    record_kat("SLHDSA128f_SK", slh_sk64, 64U);
    record_kat("SLHDSA128f_Sig", sig_buf, AREION_PQ_SLHDSA128F_SIG_SIZE);
    record_kat_bool("SLHDSA128f_Verify", areion_pq_slhdsa_verify128f(slh_pk32, msg33, 33U, sig_buf));

    fill_pattern(slh_seed96, 96U, 0x63U);
    fill_pattern(msg33, 33U, 0x64U);
    fill_pattern(opt32, 32U, 0x65U);
    areion_pq_slhdsa_keygen256f(slh_pk64, slh_sk128, slh_seed96);
    areion_pq_slhdsa_sign256f(sig_buf, slh_sk128, msg33, 33U, opt32);
    record_kat("SLHDSA256f_PK", slh_pk64, 64U);
    record_kat("SLHDSA256f_SK", slh_sk128, 128U);
    record_kat("SLHDSA256f_Sig", sig_buf, AREION_PQ_SLHDSA256F_SIG_SIZE);
    record_kat_bool("SLHDSA256f_Verify", areion_pq_slhdsa_verify256f(slh_pk64, msg33, 33U, sig_buf));

    fill_pattern(slh_seed96, 96U, 0x66U);
    fill_pattern(msg33, 33U, 0x67U);
    fill_pattern(opt32, 32U, 0x68U);
    areion_pq_slhdsa_tem_keygen256f(slh_pk64, slh_sk128, slh_seed96);
    areion_pq_slhdsa_tem_sign256f(sig_buf, slh_sk128, msg33, 33U, opt32);
    record_kat("SLHDSATEM256f_PK", slh_pk64, 64U);
    record_kat("SLHDSATEM256f_SK", slh_sk128, 128U);
    record_kat("SLHDSATEM256f_Sig", sig_buf, AREION_PQ_SLHDSA_TEM256F_SIG_SIZE);
    record_kat_bool("SLHDSATEM256f_Verify", areion_pq_slhdsa_tem_verify256f(slh_pk64, msg33, 33U, sig_buf));

    if (g_full_mode != 0) {
        fill_pattern(slh_seed48, 48U, 0x69U);
        fill_pattern(msg33, 33U, 0x6AU);
        fill_pattern(opt16, 16U, 0x6BU);
        areion_pq_slhdsa_keygen128s(slh_pk32, slh_sk64, slh_seed48);
        areion_pq_slhdsa_sign128s(sig_buf, slh_sk64, msg33, 33U, opt16);
        record_kat("SLHDSA128s_PK", slh_pk32, 32U);
        record_kat("SLHDSA128s_SK", slh_sk64, 64U);
        record_kat("SLHDSA128s_Sig", sig_buf, AREION_PQ_SLHDSA128S_SIG_SIZE);
        record_kat_bool("SLHDSA128s_Verify", areion_pq_slhdsa_verify128s(slh_pk32, msg33, 33U, sig_buf));

        fill_pattern(slh_seed96, 96U, 0x6CU);
        fill_pattern(msg33, 33U, 0x6DU);
        fill_pattern(opt32, 32U, 0x6EU);
        areion_pq_slhdsa_keygen256s(slh_pk64, slh_sk128, slh_seed96);
        areion_pq_slhdsa_sign256s(sig_buf, slh_sk128, msg33, 33U, opt32);
        record_kat("SLHDSA256s_PK", slh_pk64, 64U);
        record_kat("SLHDSA256s_SK", slh_sk128, 128U);
        record_kat("SLHDSA256s_Sig", sig_buf, AREION_PQ_SLHDSA256S_SIG_SIZE);
        record_kat_bool("SLHDSA256s_Verify", areion_pq_slhdsa_verify256s(slh_pk64, msg33, 33U, sig_buf));
    }

    /* 4. Track 3: Areion-HPKE, KDF & TEM2-SIV */
    fill_pattern(kdf_sec, sizeof(kdf_sec), 0x70U);
    fill_pattern(kdf_ctx, sizeof(kdf_ctx), 0x71U);
    areion_pq_kdf_expand(kdf_out, sizeof(kdf_out), kdf_sec, sizeof(kdf_sec), kdf_ctx, sizeof(kdf_ctx));
    record_kat("KDFExpand", kdf_out, sizeof(kdf_out));

    fill_pattern(siv_key, sizeof(siv_key), 0x72U);
    fill_pattern(siv_nonce, sizeof(siv_nonce), 0x73U);
    fill_pattern(siv_ad, sizeof(siv_ad), 0x74U);
    fill_pattern(siv_pt, sizeof(siv_pt), 0x75U);
    areion_pq_tem2_siv_encrypt(NULL, siv_tag, siv_key, siv_nonce, NULL, 0U, NULL, 0U);
    record_kat("TEM2SIV_Empty_Tag", siv_tag, 32U);
    areion_pq_tem2_siv_encrypt(siv_ct, siv_tag, siv_key, siv_nonce, siv_ad, sizeof(siv_ad), siv_pt, sizeof(siv_pt));
    record_kat("TEM2SIV_Full_CT", siv_ct, sizeof(siv_ct));
    record_kat("TEM2SIV_Full_Tag", siv_tag, 32U);
    record_kat_bool("TEM2SIV_Full_OK",
                    areion_pq_tem2_siv_decrypt(siv_dec, siv_key, siv_nonce, siv_ad, sizeof(siv_ad), siv_ct, sizeof(siv_ct), siv_tag));

    fill_pattern(hpke_shared, sizeof(hpke_shared), 0x76U);
    fill_pattern(hpke_info, sizeof(hpke_info), 0x77U);
    fill_pattern(hpke_ad, sizeof(hpke_ad), 0x78U);
    fill_pattern(hpke_pt, sizeof(hpke_pt), 0x79U);
    areion_pq_hpke_derive_keys(dem_key, base_nonce, hpke_shared, hpke_info, sizeof(hpke_info));
    record_kat("HPKEDeriveKeys_Key", dem_key, 128U);
    record_kat("HPKEDeriveKeys_Nonce", base_nonce, 32U);
    areion_pq_hpke_seal_det(hpke_ct, siv_tag, hpke_shared, hpke_info, sizeof(hpke_info),
                            0x0102030405060708ULL, hpke_ad, sizeof(hpke_ad), hpke_pt, sizeof(hpke_pt));
    record_kat("HPKESealDet_CT", hpke_ct, sizeof(hpke_ct));
    record_kat("HPKESealDet_Tag", siv_tag, 32U);
    record_kat_bool("HPKEOpenDet_OK",
                    areion_pq_hpke_open_det(hpke_dec, hpke_shared, hpke_info, sizeof(hpke_info),
                                            0x0102030405060708ULL, hpke_ad, sizeof(hpke_ad), hpke_ct, sizeof(hpke_ct), siv_tag));

    /* 5. ASURA-PQ: Witness, FAEST-ASURA, SLH-DSA-ASURA, ASURA-SIV & HPKE-ASURA */
    {
        uint8_t m_asura32[32], k_asura32[32], t_asura16[16], c_asura[32], w_asura[352];
        uint8_t m4_16[4][16], m4_32[4][32], out4_16[4][16], out4_32[4][32];
        uint8_t asura_siv_key[64], asura_siv_nonce[32], asura_siv_ad[300];
        uint8_t asura_siv_pt_short[19], asura_siv_pt_full[333];
        uint8_t asura_siv_ct[333], asura_siv_dec[333], asura_siv_tag[32];
        uint8_t hpke_asura_key[64], hpke_asura_nonce[32];

        fill_pattern(m_asura32, 32U, 0x80U);
        fill_pattern(k_asura32, 32U, 0x81U);
        fill_pattern(t_asura16, 16U, 0x82U);
        areion_pq_extract_witness_asura256(c_asura, w_asura, m_asura32, k_asura32, t_asura16);
        record_kat("ExtractWitnessAsura256_C", c_asura, 32U);
        record_kat("ExtractWitnessAsura256_W", w_asura, 352U);
        record_kat_bool("VerifyWitnessAsura256",
                        areion_pq_verify_witness_asura256(m_asura32, c_asura, k_asura32, t_asura16, w_asura));

        if (include_s_variants) {
            fill_pattern(seed32, 32U, 0x83U);
            fill_pattern(msg33, 33U, 0x84U);
            fill_pattern(opt16, 16U, 0x85U);
            areion_pq_faest_asura_keygen128s(pk48, sk64, seed32);
            areion_pq_faest_asura_sign128s(sig_buf, sk64, msg33, 33U, opt16);
            record_kat("FAESTAsura128s_PK", pk48, 48U);
            record_kat("FAESTAsura128s_SK", sk64, 64U);
            record_kat("FAESTAsura128s_Sig", sig_buf, AREION_PQ_FAEST_ASURA128S_SIG_SIZE);
            record_kat_bool("FAESTAsura128s_Verify", areion_pq_faest_asura_verify128s(pk48, msg33, 33U, sig_buf));
        }

        fill_pattern(seed32, 32U, 0x86U);
        fill_pattern(msg33, 33U, 0x87U);
        fill_pattern(opt16, 16U, 0x88U);
        areion_pq_faest_asura_keygen128f(pk48, sk64, seed32);
        areion_pq_faest_asura_sign128f(sig_buf, sk64, msg33, 33U, opt16);
        record_kat("FAESTAsura128f_PK", pk48, 48U);
        record_kat("FAESTAsura128f_SK", sk64, 64U);
        record_kat("FAESTAsura128f_Sig", sig_buf, AREION_PQ_FAEST_ASURA128F_SIG_SIZE);
        record_kat_bool("FAESTAsura128f_Verify", areion_pq_faest_asura_verify128f(pk48, msg33, 33U, sig_buf));

        if (include_s_variants) {
            fill_pattern(seed64, 64U, 0x89U);
            fill_pattern(msg33, 33U, 0x8AU);
            fill_pattern(opt32, 32U, 0x8BU);
            areion_pq_faest_asura_keygen256s(pk64, sk96, seed64);
            areion_pq_faest_asura_sign256s(sig_buf, sk96, msg33, 33U, opt32);
            record_kat("FAESTAsura256s_PK", pk64, 64U);
            record_kat("FAESTAsura256s_SK", sk96, 96U);
            record_kat("FAESTAsura256s_Sig", sig_buf, AREION_PQ_FAEST_ASURA256S_SIG_SIZE);
            record_kat_bool("FAESTAsura256s_Verify", areion_pq_faest_asura_verify256s(pk64, msg33, 33U, sig_buf));
        }

        fill_pattern(seed64, 64U, 0x8CU);
        fill_pattern(msg33, 33U, 0x8DU);
        fill_pattern(opt32, 32U, 0x8EU);
        areion_pq_faest_asura_keygen256f(pk64, sk96, seed64);
        areion_pq_faest_asura_sign256f(sig_buf, sk96, msg33, 33U, opt32);
        record_kat("FAESTAsura256f_PK", pk64, 64U);
        record_kat("FAESTAsura256f_SK", sk96, 96U);
        record_kat("FAESTAsura256f_Sig", sig_buf, AREION_PQ_FAEST_ASURA256F_SIG_SIZE);
        record_kat_bool("FAESTAsura256f_Verify", areion_pq_faest_asura_verify256f(pk64, msg33, 33U, sig_buf));

        for (i = 0U; i < 4U; i++) {
            fill_pattern(m4_16[i], 16U, (uint8_t)(0x90U + i));
            fill_pattern(m4_32[i], 32U, (uint8_t)(0x94U + i));
        }
        areion_pq_slh_f_asura128(out16, pk_seed16, adrs32, m1_16);
        record_kat("SLHFAsura128", out16, 16U);
        areion_pq_slh_f_asura128x4(out4_16, pk_seed16, adrs4, m4_16);
        record_kat("SLHFAsura128x4", &out4_16[0][0], 64U);
        areion_pq_slh_f_asura256(out32, pk_seed32, adrs32, m1_32);
        record_kat("SLHFAsura256", out32, 32U);
        areion_pq_slh_f_asura256x4(out4_32, pk_seed32, adrs4, m4_32);
        record_kat("SLHFAsura256x4", &out4_32[0][0], 128U);

        fill_pattern(slh_seed48, 48U, 0x98U);
        fill_pattern(msg33, 33U, 0x99U);
        fill_pattern(opt16, 16U, 0x9AU);
        areion_pq_slhdsa_asura_keygen128f(slh_pk32, slh_sk64, slh_seed48);
        areion_pq_slhdsa_asura_sign128f(sig_buf, slh_sk64, msg33, 33U, opt16);
        record_kat("SLHDSAAsura128f_PK", slh_pk32, 32U);
        record_kat("SLHDSAAsura128f_SK", slh_sk64, 64U);
        record_kat("SLHDSAAsura128f_Sig", sig_buf, AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE);
        record_kat_bool("SLHDSAAsura128f_Verify", areion_pq_slhdsa_asura_verify128f(slh_pk32, msg33, 33U, sig_buf));

        fill_pattern(slh_seed96, 96U, 0x9BU);
        fill_pattern(msg33, 33U, 0x9CU);
        fill_pattern(opt32, 32U, 0x9DU);
        areion_pq_slhdsa_asura_keygen256f(slh_pk64, slh_sk128, slh_seed96);
        areion_pq_slhdsa_asura_sign256f(sig_buf, slh_sk128, msg33, 33U, opt32);
        record_kat("SLHDSAAsura256f_PK", slh_pk64, 64U);
        record_kat("SLHDSAAsura256f_SK", slh_sk128, 128U);
        record_kat("SLHDSAAsura256f_Sig", sig_buf, AREION_PQ_SLHDSA_ASURA256F_SIG_SIZE);
        record_kat_bool("SLHDSAAsura256f_Verify", areion_pq_slhdsa_asura_verify256f(slh_pk64, msg33, 33U, sig_buf));

        if (g_full_mode != 0) {
            fill_pattern(slh_seed48, 48U, 0x9EU);
            fill_pattern(msg33, 33U, 0x9FU);
            fill_pattern(opt16, 16U, 0xA0U);
            areion_pq_slhdsa_asura_keygen128s(slh_pk32, slh_sk64, slh_seed48);
            areion_pq_slhdsa_asura_sign128s(sig_buf, slh_sk64, msg33, 33U, opt16);
            record_kat("SLHDSAAsura128s_PK", slh_pk32, 32U);
            record_kat("SLHDSAAsura128s_SK", slh_sk64, 64U);
            record_kat("SLHDSAAsura128s_Sig", sig_buf, AREION_PQ_SLHDSA_ASURA128S_SIG_SIZE);
            record_kat_bool("SLHDSAAsura128s_Verify", areion_pq_slhdsa_asura_verify128s(slh_pk32, msg33, 33U, sig_buf));

            fill_pattern(slh_seed96, 96U, 0xA1U);
            fill_pattern(msg33, 33U, 0xA2U);
            fill_pattern(opt32, 32U, 0xA3U);
            areion_pq_slhdsa_asura_keygen256s(slh_pk64, slh_sk128, slh_seed96);
            areion_pq_slhdsa_asura_sign256s(sig_buf, slh_sk128, msg33, 33U, opt32);
            record_kat("SLHDSAAsura256s_PK", slh_pk64, 64U);
            record_kat("SLHDSAAsura256s_SK", slh_sk128, 128U);
            record_kat("SLHDSAAsura256s_Sig", sig_buf, AREION_PQ_SLHDSA_ASURA256S_SIG_SIZE);
            record_kat_bool("SLHDSAAsura256s_Verify", areion_pq_slhdsa_asura_verify256s(slh_pk64, msg33, 33U, sig_buf));
        }

        fill_pattern(asura_siv_key, sizeof(asura_siv_key), 0xA4U);
        fill_pattern(asura_siv_nonce, sizeof(asura_siv_nonce), 0xA5U);
        fill_pattern(asura_siv_ad, sizeof(asura_siv_ad), 0xA6U);
        fill_pattern(asura_siv_pt_short, sizeof(asura_siv_pt_short), 0xA7U);
        fill_pattern(asura_siv_pt_full, sizeof(asura_siv_pt_full), 0xA8U);

        areion_pq_asura_siv_encrypt(NULL, asura_siv_tag, asura_siv_key, asura_siv_nonce, NULL, 0U, NULL, 0U);
        record_kat("AsuraSIV_Empty_Tag", asura_siv_tag, 32U);

        areion_pq_asura_siv_encrypt(asura_siv_ct, asura_siv_tag, asura_siv_key, asura_siv_nonce,
                                    asura_siv_ad, 47U, asura_siv_pt_short, sizeof(asura_siv_pt_short));
        record_kat("AsuraSIV_Short_CT", asura_siv_ct, sizeof(asura_siv_pt_short));
        record_kat("AsuraSIV_Short_Tag", asura_siv_tag, 32U);
        record_kat_bool("AsuraSIV_Short_OK",
                        areion_pq_asura_siv_decrypt(asura_siv_dec, asura_siv_key, asura_siv_nonce,
                                                    asura_siv_ad, 47U, asura_siv_ct, sizeof(asura_siv_pt_short), asura_siv_tag));

        areion_pq_asura_siv_encrypt(asura_siv_ct, asura_siv_tag, asura_siv_key, asura_siv_nonce,
                                    asura_siv_ad, sizeof(asura_siv_ad), asura_siv_pt_full, sizeof(asura_siv_pt_full));
        record_kat("AsuraSIV_Full_CT", asura_siv_ct, sizeof(asura_siv_pt_full));
        record_kat("AsuraSIV_Full_Tag", asura_siv_tag, 32U);
        record_kat_bool("AsuraSIV_Full_OK",
                        areion_pq_asura_siv_decrypt(asura_siv_dec, asura_siv_key, asura_siv_nonce,
                                                    asura_siv_ad, sizeof(asura_siv_ad), asura_siv_ct, sizeof(asura_siv_pt_full), asura_siv_tag));

        areion_pq_hpke_asura_derive_keys(hpke_asura_key, hpke_asura_nonce, hpke_shared, hpke_info, sizeof(hpke_info));
        record_kat("HPKEAsuraDeriveKeys_Key", hpke_asura_key, 64U);
        record_kat("HPKEAsuraDeriveKeys_Nonce", hpke_asura_nonce, 32U);
        areion_pq_hpke_asura_seal_det(hpke_ct, asura_siv_tag, hpke_shared, hpke_info, sizeof(hpke_info),
                                      0x0102030405060708ULL, hpke_ad, sizeof(hpke_ad), hpke_pt, sizeof(hpke_pt));
        record_kat("HPKEAsuraSealDet_CT", hpke_ct, sizeof(hpke_ct));
        record_kat("HPKEAsuraSealDet_Tag", asura_siv_tag, 32U);
        record_kat_bool("HPKEAsuraOpenDet_OK",
                        areion_pq_hpke_asura_open_det(hpke_dec, hpke_shared, hpke_info, sizeof(hpke_info),
                                                      0x0102030405060708ULL, hpke_ad, sizeof(hpke_ad), hpke_ct, sizeof(hpke_ct), asura_siv_tag));
    }

    if (g_kat_capture == NULL) {
        printf("_meta_tier=%s\n", areion_pq_tier());
        printf("_meta_tier_code=%d\n", (int)areion_pq_tier_code());
    }
    return 0;
}

static void test_all_tiers_pairwise_matrix(void) {
    static const areion_pq_tier_t all_tiers[] = {
        AREION_PQ_TIER_PUREC,
        AREION_PQ_TIER_AESNI,
        AREION_PQ_TIER_VEX,
        AREION_PQ_TIER_VAESAVX2,
        AREION_PQ_TIER_AVX512,
        AREION_PQ_TIER_ARM64
    };
    static const char *const all_tier_names[] = {
        "purec", "aesni", "vex", "vaesavx2", "avx512", "arm64"
    };
    size_t num_supported = 0U;
    size_t t, a, b, k;

    for (t = 0U; t < sizeof(all_tiers) / sizeof(all_tiers[0]); t++) {
        areion_pq_tier_t tier = all_tiers[t];
        if (!areion_pq_tier_supported(tier)) {
            continue;
        }
        if (areion_pq_set_tier_code(tier) != 0) {
            (void)fprintf(stderr, "FAIL: areion_pq_set_tier_code(%d) failed\n", (int)tier);
            g_failures++;
            continue;
        }
        if (strcmp(areion_pq_tier(), all_tier_names[t]) != 0 || areion_pq_tier_code() != tier) {
            (void)fprintf(stderr, "FAIL: tier introspection mismatch for %s\n", all_tier_names[t]);
            g_failures++;
        }

        memset(&g_tier_kats[num_supported], 0, sizeof(g_tier_kats[0]));
        g_tier_kats[num_supported].tier_name = all_tier_names[t];
        g_tier_kats[num_supported].tier_code = tier;
        g_kat_capture = &g_tier_kats[num_supported];
        (void)dump_kat_for_tier(NULL, g_full_mode);
        g_kat_capture = NULL;
        num_supported++;
    }

    printf("Testing pairwise tier_A x tier_B KAT matrix (%u tiers, %u entries) ... ",
           (unsigned)num_supported, (unsigned)(num_supported > 0U ? g_tier_kats[0].count : 0U));
    (void)fflush(stdout);

    for (a = 0U; a < num_supported; a++) {
        for (b = 0U; b < num_supported; b++) {
            if (g_tier_kats[a].count != g_tier_kats[b].count) {
                (void)fprintf(stderr, "FAIL: tier KAT count mismatch [%s=%u vs %s=%u]\n",
                        g_tier_kats[a].tier_name, (unsigned)g_tier_kats[a].count,
                        g_tier_kats[b].tier_name, (unsigned)g_tier_kats[b].count);
                g_failures++;
                continue;
            }
            for (k = 0U; k < g_tier_kats[a].count; k++) {
                const pq_kat_entry_t *ea = &g_tier_kats[a].entries[k];
                const pq_kat_entry_t *eb = &g_tier_kats[b].entries[k];
                if (strcmp(ea->name, eb->name) != 0 || memcmp(ea->digest, eb->digest, 64U) != 0) {
                    (void)fprintf(stderr, "FAIL: pairwise tier matrix mismatch [%s <-> %s] on %s\n",
                            g_tier_kats[a].tier_name, g_tier_kats[b].tier_name, ea->name);
                    g_failures++;
                }
            }
        }
    }
    printf("OK\n");
}

/* =========================================================================
 * 6. Multi-Threaded Concurrency Stress Test (pthread)
 * ========================================================================= */

#if AREION_PQ_HAS_PTHREAD_TEST
typedef struct {
    uint8_t m[32];
    uint8_t k1[32];
    uint8_t k2[32];
    uint8_t exp_c[32];
    uint8_t exp_w[288];
    uint8_t exp_c_asura[32];
    uint8_t exp_w_asura[352];
    uint8_t siv_key[128];
    uint8_t siv_nonce[32];
    uint8_t siv_pt[64];
    uint8_t exp_ct[64];
    uint8_t exp_tag[32];
    uint8_t exp_ct_asura[64];
    uint8_t exp_tag_asura[32];
    int thread_errors;
} pq_mt_worker_ctx_t;

static void *pq_mt_worker_fn(void *arg) {
    pq_mt_worker_ctx_t *ctx = (pq_mt_worker_ctx_t *)arg;
    uint8_t c[32], w[352], ct[64], dec[64], tag[32];
    size_t iter;

    for (iter = 0U; iter < 64U; iter++) {
        const char *tname = areion_pq_tier();
        if (tname == NULL || tname[0] == '\0' || !areion_pq_tier_supported(areion_pq_tier_code())) {
            ctx->thread_errors++;
            break;
        }
        areion_pq_extract_witness256(c, w, ctx->m, ctx->k1, ctx->k2);
        if (memcmp(c, ctx->exp_c, 32U) != 0 || memcmp(w, ctx->exp_w, 288U) != 0) {
            ctx->thread_errors++;
            break;
        }
        if (areion_pq_verify_witness256(ctx->m, c, ctx->k1, ctx->k2, w) != 1) {
            ctx->thread_errors++;
            break;
        }
        areion_pq_extract_witness_asura256(c, w, ctx->m, ctx->k1, ctx->k2);
        if (memcmp(c, ctx->exp_c_asura, 32U) != 0 || memcmp(w, ctx->exp_w_asura, 352U) != 0) {
            ctx->thread_errors++;
            break;
        }
        if (areion_pq_verify_witness_asura256(ctx->m, c, ctx->k1, ctx->k2, w) != 1) {
            ctx->thread_errors++;
            break;
        }
        areion_pq_tem2_siv_encrypt(ct, tag, ctx->siv_key, ctx->siv_nonce, ctx->m, 32U, ctx->siv_pt, 64U);
        if (memcmp(ct, ctx->exp_ct, 64U) != 0 || memcmp(tag, ctx->exp_tag, 32U) != 0) {
            ctx->thread_errors++;
            break;
        }
        if (areion_pq_tem2_siv_decrypt(dec, ctx->siv_key, ctx->siv_nonce, ctx->m, 32U, ct, 64U, tag) != 1 ||
            memcmp(dec, ctx->siv_pt, 64U) != 0) {
            ctx->thread_errors++;
            break;
        }
        areion_pq_asura_siv_encrypt(ct, tag, ctx->siv_key, ctx->siv_nonce, ctx->m, 32U, ctx->siv_pt, 64U);
        if (memcmp(ct, ctx->exp_ct_asura, 64U) != 0 || memcmp(tag, ctx->exp_tag_asura, 32U) != 0) {
            ctx->thread_errors++;
            break;
        }
        if (areion_pq_asura_siv_decrypt(dec, ctx->siv_key, ctx->siv_nonce, ctx->m, 32U, ct, 64U, tag) != 1 ||
            memcmp(dec, ctx->siv_pt, 64U) != 0) {
            ctx->thread_errors++;
            break;
        }
        if (iter == 0U) {
            /* Reuse a single shared stack signature buffer to stay well inside 128 KiB musl thread stacks */
            uint8_t f_pk[AREION_PQ_FAEST_ASURA128_PK_SIZE];
            uint8_t f_sk[AREION_PQ_FAEST_ASURA128_SK_SIZE];
            uint8_t f_sig[AREION_PQ_FAEST_ASURA128F_SIG_SIZE];
            areion_pq_faest_keygen128f(f_pk, f_sk, ctx->k1);
            areion_pq_faest_sign128f(f_sig, f_sk, ctx->m, 32U, ctx->k2);
            if (areion_pq_faest_verify128f(f_pk, ctx->m, 32U, f_sig) != 1) {
                ctx->thread_errors++;
                areion_pq_zeroize(f_sk, sizeof(f_sk));
                break;
            }
            areion_pq_faest_asura_keygen128f(f_pk, f_sk, ctx->k1);
            areion_pq_faest_asura_sign128f(f_sig, f_sk, ctx->m, 32U, ctx->k2);
            if (areion_pq_faest_asura_verify128f(f_pk, ctx->m, 32U, f_sig) != 1) {
                ctx->thread_errors++;
                areion_pq_zeroize(f_sk, sizeof(f_sk));
                break;
            }
            areion_pq_zeroize(f_sk, sizeof(f_sk));
        }
    }
    return NULL;
}

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || defined(__SANITIZE_UNDEFINED__) || \
    __has_feature(address_sanitizer) || __has_feature(memory_sanitizer) || \
    __has_feature(thread_sanitizer) || __has_feature(undefined_behavior_sanitizer)
#define AREION_PQ_HAS_STACK128K_TEST 0
#else
#define AREION_PQ_HAS_STACK128K_TEST 1
#endif

#if AREION_PQ_HAS_STACK128K_TEST
typedef struct {
    uint8_t seed[32];
    uint8_t msg[32];
    uint8_t opt[16];
    uint8_t sig[AREION_PQ_FAEST_ASURA128F_SIG_SIZE];
    int ok;
} pq_stack128k_ctx_t;

static void *pq_stack128k_worker_fn(void *arg) {
    pq_stack128k_ctx_t *ctx = (pq_stack128k_ctx_t *)arg;
    uint8_t pk[AREION_PQ_FAEST_ASURA128_PK_SIZE];
    uint8_t sk[AREION_PQ_FAEST_ASURA128_SK_SIZE];
    int ok1, ok2;

    areion_pq_faest_keygen128f(pk, sk, ctx->seed);
    areion_pq_faest_sign128f(ctx->sig, sk, ctx->msg, sizeof(ctx->msg), ctx->opt);
    ok1 = areion_pq_faest_verify128f(pk, ctx->msg, sizeof(ctx->msg), ctx->sig);

    areion_pq_faest_asura_keygen128f(pk, sk, ctx->seed);
    areion_pq_faest_asura_sign128f(ctx->sig, sk, ctx->msg, sizeof(ctx->msg), ctx->opt);
    ok2 = areion_pq_faest_asura_verify128f(pk, ctx->msg, sizeof(ctx->msg), ctx->sig);

    areion_pq_zeroize(sk, sizeof(sk));
    ctx->ok = (ok1 == 1 && ok2 == 1) ? 1 : 0;
    return NULL;
}
#endif

static void test_128k_thread_stack_budget(void) {
#if AREION_PQ_HAS_STACK128K_TEST
    pthread_t th;
    pthread_attr_t attr;
    static pq_stack128k_ctx_t sctx;
    size_t stack_sz = 128U * 1024U;
    int rc;

#if defined(PTHREAD_STACK_MIN)
    if ((size_t)PTHREAD_STACK_MIN > stack_sz) {
        stack_sz = (size_t)PTHREAD_STACK_MIN;
    }
#endif
    memset(&sctx, 0, sizeof(sctx));
    fill_pattern(sctx.seed, sizeof(sctx.seed), 0x51U);
    fill_pattern(sctx.msg, sizeof(sctx.msg), 0x52U);
    fill_pattern(sctx.opt, sizeof(sctx.opt), 0x53U);

    printf("Testing 128 KiB thread-stack budget (FAEST-128f & FAEST-ASURA-128f) ... ");
    (void)fflush(stdout);
    if (pthread_attr_init(&attr) != 0) {
        (void)fprintf(stderr, "FAIL: pthread_attr_init failed\n");
        g_failures++;
        return;
    }
    rc = pthread_attr_setstacksize(&attr, stack_sz);
    if (rc == 0) {
        if (pthread_create(&th, &attr, pq_stack128k_worker_fn, &sctx) != 0) {
            (void)fprintf(stderr, "FAIL: pthread_create with 128 KiB stack failed\n");
            g_failures++;
            (void)pthread_attr_destroy(&attr);
            return;
        }
        (void)pthread_join(th, NULL);
        check_true("128 KiB thread-stack FAEST-ASURA-128f roundtrip", sctx.ok == 1);
    }
    (void)pthread_attr_destroy(&attr);
    printf("OK\n");
#endif
}

static void test_multithreaded_dispatch(void) {
    pthread_t threads[8];
    pq_mt_worker_ctx_t ctxs[8];
    size_t i;

    (void)areion_pq_set_tier_code(AREION_PQ_TIER_AUTO);
    for (i = 0U; i < 8U; i++) {
        memset(&ctxs[i], 0, sizeof(ctxs[i]));
        fill_pattern(ctxs[i].m, 32U, (uint8_t)(0x10U + i));
        fill_pattern(ctxs[i].k1, 32U, (uint8_t)(0x20U + i));
        fill_pattern(ctxs[i].k2, 32U, (uint8_t)(0x30U + i));
        areion_pq_extract_witness256(ctxs[i].exp_c, ctxs[i].exp_w, ctxs[i].m, ctxs[i].k1, ctxs[i].k2);
        areion_pq_extract_witness_asura256(ctxs[i].exp_c_asura, ctxs[i].exp_w_asura, ctxs[i].m, ctxs[i].k1, ctxs[i].k2);
        fill_pattern(ctxs[i].siv_key, 128U, (uint8_t)(0x40U + i));
        fill_pattern(ctxs[i].siv_nonce, 32U, (uint8_t)(0x50U + i));
        fill_pattern(ctxs[i].siv_pt, 64U, (uint8_t)(0x60U + i));
        areion_pq_tem2_siv_encrypt(ctxs[i].exp_ct, ctxs[i].exp_tag,
                                   ctxs[i].siv_key, ctxs[i].siv_nonce, ctxs[i].m, 32U, ctxs[i].siv_pt, 64U);
        areion_pq_asura_siv_encrypt(ctxs[i].exp_ct_asura, ctxs[i].exp_tag_asura,
                                    ctxs[i].siv_key, ctxs[i].siv_nonce, ctxs[i].m, 32U, ctxs[i].siv_pt, 64U);
    }

    printf("Testing 8-thread concurrent dispatch (%s) ... ", areion_pq_tier());
    (void)fflush(stdout);
    for (i = 0U; i < 8U; i++) {
        if (pthread_create(&threads[i], NULL, pq_mt_worker_fn, &ctxs[i]) != 0) {
            (void)fprintf(stderr, "FAIL: pthread_create failed on thread %u\n", (unsigned)i);
            g_failures++;
            return;
        }
    }
    for (i = 0U; i < 8U; i++) {
        (void)pthread_join(threads[i], NULL);
        if (ctxs[i].thread_errors != 0) {
            (void)fprintf(stderr, "FAIL: thread %u reported %d error(s)\n", (unsigned)i, ctxs[i].thread_errors);
            g_failures++;
        }
    }
    printf("OK\n");

    test_128k_thread_stack_budget();
}
#endif

/* =========================================================================
 * 7. Industrial Hardening: Unaligned, Win64 ABI, Timecop & dudect
 * ========================================================================= */

#if defined(_WIN64) && (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
typedef void (*win64_cb_fn_t)(void *ctx);

typedef struct {
    win64_cb_fn_t fn;
    void *ctx;
    const uint8_t (*xmm_want)[16];
    const uint64_t *gpr_want;
    uint64_t *gpr_got;
    uint8_t (*xmm_got)[16];
} win64_check_args_t;

static AREION_PQ_NOINLINE void win64_invoke_check(const char *label, win64_cb_fn_t fn, void *ctx) {
    AREION_PQ_ALIGN64 uint8_t xmm_want[10][16];
    AREION_PQ_ALIGN64 uint8_t xmm_got[10][16];
    const uint64_t gpr_want[2] = { 0xCAFEBABE11223344ULL, 0xDEADBEEF55667788ULL };
    uint64_t gpr_got[2];
    win64_check_args_t args;
    size_t r, b;

    gpr_got[0] = 0ULL;
    gpr_got[1] = 0ULL;
    for (r = 0U; r < 10U; r++) {
        for (b = 0U; b < 16U; b++) {
            xmm_want[r][b] = (uint8_t)(0xA0U + r * 17U + b * 3U);
            xmm_got[r][b] = 0U;
        }
    }

    args.fn = fn;
    args.ctx = ctx;
    args.xmm_want = (const uint8_t (*)[16])xmm_want;
    args.gpr_want = gpr_want;
    args.gpr_got = gpr_got;
    args.xmm_got = xmm_got;

    __asm__ __volatile__(
        "movq 16(%%rbx), %%rax\n\t"
        "movdqu 0(%%rax), %%xmm6\n\t"
        "movdqu 16(%%rax), %%xmm7\n\t"
        "movdqu 32(%%rax), %%xmm8\n\t"
        "movdqu 48(%%rax), %%xmm9\n\t"
        "movdqu 64(%%rax), %%xmm10\n\t"
        "movdqu 80(%%rax), %%xmm11\n\t"
        "movdqu 96(%%rax), %%xmm12\n\t"
        "movdqu 112(%%rax), %%xmm13\n\t"
        "movdqu 128(%%rax), %%xmm14\n\t"
        "movdqu 144(%%rax), %%xmm15\n\t"
        "movq 24(%%rbx), %%rax\n\t"
        "movq 0(%%rax), %%rsi\n\t"
        "movq 8(%%rax), %%rdi\n\t"
        "subq $32, %%rsp\n\t"
        "movq 8(%%rbx), %%rcx\n\t"
        "call *0(%%rbx)\n\t"
        "addq $32, %%rsp\n\t"
        "movq 32(%%rbx), %%rax\n\t"
        "movq %%rsi, 0(%%rax)\n\t"
        "movq %%rdi, 8(%%rax)\n\t"
        "movq 40(%%rbx), %%rax\n\t"
        "movdqu %%xmm6, 0(%%rax)\n\t"
        "movdqu %%xmm7, 16(%%rax)\n\t"
        "movdqu %%xmm8, 32(%%rax)\n\t"
        "movdqu %%xmm9, 48(%%rax)\n\t"
        "movdqu %%xmm10, 64(%%rax)\n\t"
        "movdqu %%xmm11, 80(%%rax)\n\t"
        "movdqu %%xmm12, 96(%%rax)\n\t"
        "movdqu %%xmm13, 112(%%rax)\n\t"
        "movdqu %%xmm14, 128(%%rax)\n\t"
        "movdqu %%xmm15, 144(%%rax)\n\t"
        :
        : "b"(&args)
        : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "cc", "memory"
    );

    if (gpr_got[0] != gpr_want[0] || gpr_got[1] != gpr_want[1]) {
        (void)fprintf(stderr, "FAIL [%s/_WIN64]: %s clobbered RSI/RDI\n", areion_pq_tier(), label);
        g_failures++;
    }
    if (memcmp(xmm_got, xmm_want, sizeof(xmm_want)) != 0) {
        (void)fprintf(stderr, "FAIL [%s/_WIN64]: %s clobbered XMM6..XMM15\n", areion_pq_tier(), label);
        g_failures++;
    }
}

static void win64_cb_all(void *ctx) {
    uint8_t m[32] = {0}, k1[32] = {0}, k2[32] = {0}, c[32] = {0}, w[352] = {0};
    uint8_t a16[64], b16[64], chi16[16], out16[16], want16[16];
    (void)ctx;
    fill_pattern(a16, sizeof(a16), 0x11U);
    fill_pattern(b16, sizeof(b16), 0x22U);
    fill_pattern(chi16, sizeof(chi16), 0x33U);
    areion_pq_extract_witness256(c, w, m, k1, k2);
    areion_pq_extract_witness_asura256(c, w, m, k1, k2);
    areion_pq_gf128_mul(out16, a16, b16);
    areion_pq_gf128_mul_core(want16, a16, b16);
    check_bytes_eq("win64_cb_all GF128Mul(a, b) == GF128MulCore(a, b)", out16, want16, 16U);
    areion_pq_gf128_polymac(out16, a16, b16, 4U, chi16);
    memset(want16, 0, sizeof(want16));
    areion_pq_gf128_polymac_purec(want16, a16, b16, 4U, chi16);
    check_bytes_eq("win64_cb_all GF128PolyMAC == GF128PolyMACPureC", out16, want16, 16U);
    areion_pq_dispatch_vole_xor_row(w, w + 16, 256U);
}
#endif

static void test_win64_callee_saved_abi(void) {
#if defined(_WIN64) && (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    win64_invoke_check("all_pq_kernels_win64_abi", win64_cb_all, NULL);
#endif
}

static void test_unaligned_and_overlap(void) {
    static const size_t offsets[4] = { 1U, 2U, 3U, 7U };
    uint8_t raw_a[512], raw_b[512], raw_c[512], raw_d[512];
    uint8_t ref_c[32], ref_w[288], ref_c_asura[32], ref_w_asura[352], ref_16[16], ref_vole[352];
    uint8_t m[32], k1[32], k2[32], poly_a[64], poly_b[64], chi[16];
    size_t idx;

    fill_pattern(m, 32U, 0xC0U);
    fill_pattern(k1, 32U, 0xC1U);
    fill_pattern(k2, 32U, 0xC2U);
    fill_pattern(poly_a, 64U, 0xC3U);
    fill_pattern(poly_b, 64U, 0xC4U);
    fill_pattern(chi, 16U, 0xC5U);

    areion_pq_extract_witness256(ref_c, ref_w, m, k1, k2);
    areion_pq_extract_witness_asura256(ref_c_asura, ref_w_asura, m, k1, k2);
    areion_pq_gf128_polymac(ref_16, poly_a, poly_b, 4U, chi);

    for (idx = 0U; idx < 4U; idx++) {
        size_t off = offsets[idx];
        uint8_t *pa = raw_a + off;
        uint8_t *pb = raw_b + off;
        uint8_t *pc = raw_c + off;
        uint8_t *pd = raw_d + off;

        memcpy(pa, m, 32U);
        memcpy(pb, k1, 32U);
        memcpy(pc, k2, 32U);
        areion_pq_extract_witness256(pa, pd, pa, pb, pc);
        check_bytes_eq("unaligned overlap ExtractWitness256 C", pa, ref_c, 32U);
        check_bytes_eq("unaligned ExtractWitness256 W", pd, ref_w, 288U);
        check_true("unaligned VerifyWitness256", areion_pq_verify_witness256(m, pa, pb, pc, pd) == 1);

        memcpy(pa, m, 32U);
        memcpy(pb, k1, 32U);
        memcpy(pc, k2, 16U);
        areion_pq_extract_witness_asura256(pa, pd, pa, pb, pc);
        check_bytes_eq("unaligned overlap ExtractWitnessAsura256 C", pa, ref_c_asura, 32U);
        check_bytes_eq("unaligned ExtractWitnessAsura256 W", pd, ref_w_asura, 352U);
        check_true("unaligned VerifyWitnessAsura256", areion_pq_verify_witness_asura256(m, pa, pb, pc, pd) == 1);

        memcpy(pa, poly_a, 64U);
        memcpy(pb, poly_b, 64U);
        memcpy(pc, chi, 16U);
        areion_pq_gf128_polymac(pd, pa, pb, 4U, pc);
        check_bytes_eq("unaligned GF128PolyMAC", pd, ref_16, 16U);

        fill_pattern(ref_vole, 352U, 0xC6U);
        fill_pattern(pa, 352U, 0xC6U);
        fill_pattern(pb, 352U, 0xC7U);
        areion_pq_dispatch_vole_xor_row(pa, pb, 0U);
        areion_pq_dispatch_vole_xor_row_nowipe(pa, pb, 0U);
        check_bytes_eq("vole_xor_row len=0 no-op", pa, ref_vole, 352U);
        areion_pq_vole_xor_row_purec(ref_vole, pb, 352U);
        areion_pq_dispatch_vole_xor_row(pa, pb, 352U);
        check_bytes_eq("unaligned dispatch_vole_xor_row", pa, ref_vole, 352U);

        fill_pattern(ref_vole, 16U, 0xC8U);
        fill_pattern(pa, 16U, 0xC8U);
        fill_pattern(pc, 16U, 0xC8U);
        areion_pq_vole_xor_row_purec(ref_vole, pb, 7U);
        areion_pq_dispatch_vole_xor_row(pa, pb, 7U);
        areion_pq_dispatch_vole_xor_row_nowipe(pc, pb, 7U);
        check_bytes_eq("unaligned dispatch_vole_xor_row len=7", pa, ref_vole, 16U);
        check_bytes_eq("unaligned dispatch_vole_xor_row_nowipe len=7", pc, ref_vole, 16U);
    }
}

static void vg_make_mem_undefined(const void *p, size_t n) {
#if !defined(_WIN32) && (defined(__x86_64__) || defined(__aarch64__)) && (defined(__GNUC__) || defined(__clang__)) && \
    !__has_feature(memory_sanitizer) && !__has_feature(address_sanitizer) && \
    !__has_feature(thread_sanitizer) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
    volatile unsigned long args[6];
    unsigned long vg_res = 0UL;
    args[0] = 0x4d430001UL; /* VG_USERREQ__MAKE_MEM_UNDEFINED */
    args[1] = (unsigned long)(uintptr_t)p;
    args[2] = (unsigned long)n;
    args[3] = 0UL;
    args[4] = 0UL;
    args[5] = 0UL;
#if defined(__x86_64__)
    __asm__ __volatile__(
        "rolq $3,  %%rdi ; rolq $13, %%rdi\n\t"
        "rolq $61, %%rdi ; rolq $51, %%rdi\n\t"
        "xchgq %%rbx, %%rbx"
        : "=d"(vg_res)
        : "a"(&args[0]), "0"(0UL)
        : "cc", "memory"
    );
#else
    __asm__ __volatile__(
        "mov x3, %1\n\t"
        "mov x4, %2\n\t"
        "ror x12, x12, #3  ; ror x12, x12, #13\n\t"
        "ror x12, x12, #51 ; ror x12, x12, #61\n\t"
        "orr x10, x10, x10\n\t"
        "mov %0, x3"
        : "=r"(vg_res)
        : "r"(0UL), "r"(&args[0])
        : "cc", "memory", "x3", "x4"
    );
#endif
    (void)vg_res;
#else
    (void)p;
    (void)n;
#endif
}

static void vg_make_mem_defined(const void *p, size_t n) {
#if !defined(_WIN32) && (defined(__x86_64__) || defined(__aarch64__)) && (defined(__GNUC__) || defined(__clang__)) && \
    !__has_feature(memory_sanitizer) && !__has_feature(address_sanitizer) && \
    !__has_feature(thread_sanitizer) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
    volatile unsigned long args[6];
    unsigned long vg_res = 0UL;
    args[0] = 0x4d430002UL; /* VG_USERREQ__MAKE_MEM_DEFINED */
    args[1] = (unsigned long)(uintptr_t)p;
    args[2] = (unsigned long)n;
    args[3] = 0UL;
    args[4] = 0UL;
    args[5] = 0UL;
#if defined(__x86_64__)
    __asm__ __volatile__(
        "rolq $3,  %%rdi ; rolq $13, %%rdi\n\t"
        "rolq $61, %%rdi ; rolq $51, %%rdi\n\t"
        "xchgq %%rbx, %%rbx"
        : "=d"(vg_res)
        : "a"(&args[0]), "0"(0UL)
        : "cc", "memory"
    );
#else
    __asm__ __volatile__(
        "mov x3, %1\n\t"
        "mov x4, %2\n\t"
        "ror x12, x12, #3  ; ror x12, x12, #13\n\t"
        "ror x12, x12, #51 ; ror x12, x12, #61\n\t"
        "orr x10, x10, x10\n\t"
        "mov %0, x3"
        : "=r"(vg_res)
        : "r"(0UL), "r"(&args[0])
        : "cc", "memory", "x3", "x4"
    );
#endif
    (void)vg_res;
#else
    (void)p;
    (void)n;
#endif
}

static void test_timecop_constant_time(void) {
    uint8_t m[32] = {0}, k1[32] = {0}, k2[32] = {0}, c[32] = {0}, w[288] = {0}, w_em2[576] = {0}, w_asura[352] = {0};
    uint8_t a16[64] = {0}, b16[64] = {0}, chi16[16] = {0}, out16[16] = {0};
    uint8_t siv_key[128] = {0}, siv_nonce[32] = {0}, siv_ad[64] = {0}, siv_pt[145] = {0}, siv_ct[145] = {0}, siv_tag[32] = {0};

    vg_make_mem_undefined(m, sizeof(m));
    vg_make_mem_undefined(k1, sizeof(k1));
    vg_make_mem_undefined(k2, sizeof(k2));
    vg_make_mem_undefined(a16, sizeof(a16));
    vg_make_mem_undefined(b16, sizeof(b16));
    vg_make_mem_undefined(chi16, sizeof(chi16));
    vg_make_mem_undefined(siv_key, sizeof(siv_key));
    vg_make_mem_undefined(siv_nonce, sizeof(siv_nonce));
    vg_make_mem_undefined(siv_ad, sizeof(siv_ad));
    vg_make_mem_undefined(siv_pt, sizeof(siv_pt));

    areion_pq_gf128_mul(out16, a16, b16);
    areion_pq_gf128_polymac(out16, a16, b16, 4U, chi16);
    areion_pq_extract_witness256(c, w, m, k1, k2);
    (void)areion_pq_verify_witness256(m, c, k1, k2, w);
    areion_pq_extract_witness_em2_256(c, w_em2, m, k1, k2);
    (void)areion_pq_verify_witness_em2_256(m, c, k1, k2, w_em2);
    areion_pq_extract_witness_asura256(c, w_asura, m, k1, k2);
    (void)areion_pq_verify_witness_asura256(m, c, k1, k2, w_asura);
    areion_pq_tem2_siv_encrypt(siv_ct, siv_tag, siv_key, siv_nonce, siv_ad, 64U, siv_pt, 64U);
    areion_pq_asura_siv_encrypt(siv_ct, siv_tag, siv_key, siv_nonce, siv_ad, 19U, siv_pt, 19U);
    areion_pq_asura_siv_encrypt(siv_ct, siv_tag, siv_key, siv_nonce, siv_ad, 64U, siv_pt, 145U);

    vg_make_mem_defined(m, sizeof(m));
    vg_make_mem_defined(k1, sizeof(k1));
    vg_make_mem_defined(k2, sizeof(k2));
    vg_make_mem_defined(c, sizeof(c));
    vg_make_mem_defined(w, sizeof(w));
    vg_make_mem_defined(w_em2, sizeof(w_em2));
    vg_make_mem_defined(w_asura, sizeof(w_asura));
    vg_make_mem_defined(a16, sizeof(a16));
    vg_make_mem_defined(b16, sizeof(b16));
    vg_make_mem_defined(chi16, sizeof(chi16));
    vg_make_mem_defined(out16, sizeof(out16));
    vg_make_mem_defined(siv_key, sizeof(siv_key));
    vg_make_mem_defined(siv_nonce, sizeof(siv_nonce));
    vg_make_mem_defined(siv_ad, sizeof(siv_ad));
    vg_make_mem_defined(siv_pt, sizeof(siv_pt));
    vg_make_mem_defined(siv_ct, sizeof(siv_ct));
    vg_make_mem_defined(siv_tag, sizeof(siv_tag));
}

static void corrupt_sk_cpub_tail(uint8_t *dst, const uint8_t *src, size_t prefix_len, int mode) {
    memcpy(dst, src, prefix_len + 32U);
    if (mode == 0) {
        dst[prefix_len] ^= 0x01U;
    } else if (mode == 1) {
        dst[prefix_len + 31U] ^= 0x80U;
    } else if (mode == 2) {
        memset(&dst[prefix_len], 0x00, 32U);
    } else if (mode == 3) {
        memset(&dst[prefix_len], 0xFF, 32U);
    } else {
        size_t i;
        for (i = 0U; i < 32U; i++) {
            dst[prefix_len + i] = (uint8_t)(src[prefix_len + i] ^ (uint8_t)(0x5AU + 7U * i));
        }
    }
}

static void test_faest_corrupted_sk_cpub_immunity(int run_slow_s_variants) {
    uint8_t seed32[32], seed64[64], msg[37];
    uint8_t opts16[3][16], opts32[3][32];
    uint8_t pk48[48], bad_pk48[48], sk64[64], bad_sk64[64];
    uint8_t pk64[64], bad_pk64[64], sk96[96], bad_sk96[96];
    static uint8_t ref_det[AREION_PQ_FAEST_EM2_256F_SIG_SIZE];
    static uint8_t ref_hedged[AREION_PQ_FAEST_EM2_256F_SIG_SIZE];
    static uint8_t mut_sig[AREION_PQ_FAEST_EM2_256F_SIG_SIZE];
    static uint8_t sm_mut[AREION_PQ_FAEST_ASURA128F_SIG_SIZE + 64U];
    unsigned long long smlen = 0ULL;
    size_t pq_siglen = 0U;
    int max_modes = run_slow_s_variants ? 5 : 1;
    int max_queries = run_slow_s_variants ? 3 : 1;
    int mode, q;

    fill_pattern(seed32, sizeof(seed32), 0xC1U);
    fill_pattern(seed64, sizeof(seed64), 0xC2U);
    fill_pattern(msg, sizeof(msg), 0xC3U);
    for (q = 0; q < 3; q++) {
        fill_pattern(opts16[q], 16U, (uint8_t)(0xD0U + 17U * (unsigned)q));
        fill_pattern(opts32[q], 32U, (uint8_t)(0xE0U + 19U * (unsigned)q));
    }

    /* 1. FAEST-128f (+ PQClean + SUPERCOP + TIMECOP tail taint isolation) */
    areion_pq_faest_keygen128f(pk48, sk64, seed32);
    areion_pq_faest_sign128f(ref_det, sk64, msg, sizeof(msg), NULL);
    check_true("FAEST-128f ref verify",
               areion_pq_faest_verify128f(pk48, msg, sizeof(msg), ref_det) == 1);
    for (mode = 0; mode < max_modes; mode++) {
        corrupt_sk_cpub_tail(bad_sk64, sk64, 32U, mode);
        areion_pq_faest_sign128f(mut_sig, bad_sk64, msg, sizeof(msg), NULL);
        check_bytes_eq("FAEST-128f corrupted sk tail det invariant",
                       mut_sig, ref_det, AREION_PQ_FAEST128F_SIG_SIZE);
        if (mode == 0) {
            memcpy(&bad_pk48[0], &pk48[0], 16U);
            memcpy(&bad_pk48[16], &bad_sk64[32], 32U);
            check_true("FAEST-128f corrupted sk tail reject bad pk",
                       areion_pq_faest_verify128f(bad_pk48, msg, sizeof(msg), mut_sig) == 0);

            g_failures += PQCLEAN_FAESTAREION128F_CLEAN_crypto_sign_signature(
                mut_sig, &pq_siglen, msg, sizeof(msg), bad_sk64);
            check_true("PQClean FAEST-128f corrupted sk tail verify",
                       PQCLEAN_FAESTAREION128F_CLEAN_crypto_sign_verify(
                           mut_sig, pq_siglen, msg, sizeof(msg), pk48) == 0);

            g_failures += supercop_faest128f_sign(sm_mut, &smlen, msg, sizeof(msg), bad_sk64);
            check_true("SUPERCOP FAEST-128f corrupted sk tail verify",
                       areion_pq_faest_verify128f(pk48, msg, sizeof(msg), sm_mut) == 1);
        }
    }
    for (q = 0; q < max_queries; q++) {
        areion_pq_faest_sign128f(ref_hedged, sk64, msg, sizeof(msg), opts16[q]);
        corrupt_sk_cpub_tail(bad_sk64, sk64, 32U, q + 2);
        areion_pq_faest_sign128f(mut_sig, bad_sk64, msg, sizeof(msg), opts16[q]);
        check_bytes_eq("FAEST-128f corrupted sk tail multi-query hedged invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST128F_SIG_SIZE);
    }
    memcpy(bad_sk64, sk64, sizeof(sk64));
    vg_make_mem_undefined(&bad_sk64[32], 32U);
    areion_pq_faest_sign128f(mut_sig, bad_sk64, msg, sizeof(msg), NULL);
    check_bytes_eq("FAEST-128f Valgrind undefined sk[32..63] isolation",
                   mut_sig, ref_det, AREION_PQ_FAEST128F_SIG_SIZE);
    vg_make_mem_defined(&bad_sk64[32], 32U);

    /* 2. FAEST-256f (+ PQClean + TIMECOP tail taint isolation) */
    areion_pq_faest_keygen256f(pk64, sk96, seed64);
    areion_pq_faest_sign256f(ref_det, sk96, msg, sizeof(msg), NULL);
    check_true("FAEST-256f ref verify",
               areion_pq_faest_verify256f(pk64, msg, sizeof(msg), ref_det) == 1);
    for (mode = 0; mode < max_modes; mode++) {
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, mode);
        areion_pq_faest_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), NULL);
        check_bytes_eq("FAEST-256f corrupted sk tail det invariant",
                       mut_sig, ref_det, AREION_PQ_FAEST256F_SIG_SIZE);
        if (mode == 0) {
            memcpy(&bad_pk64[0], &pk64[0], 32U);
            memcpy(&bad_pk64[32], &bad_sk96[64], 32U);
            check_true("FAEST-256f corrupted sk tail reject bad pk",
                       areion_pq_faest_verify256f(bad_pk64, msg, sizeof(msg), mut_sig) == 0);

            g_failures += PQCLEAN_FAESTAREION256F_CLEAN_crypto_sign_signature(
                mut_sig, &pq_siglen, msg, sizeof(msg), bad_sk96);
            check_true("PQClean FAEST-256f corrupted sk tail verify",
                       PQCLEAN_FAESTAREION256F_CLEAN_crypto_sign_verify(
                           mut_sig, pq_siglen, msg, sizeof(msg), pk64) == 0);
        }
    }
    for (q = 0; q < max_queries; q++) {
        areion_pq_faest_sign256f(ref_hedged, sk96, msg, sizeof(msg), opts32[q]);
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, q + 2);
        areion_pq_faest_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), opts32[q]);
        check_bytes_eq("FAEST-256f corrupted sk tail multi-query hedged invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST256F_SIG_SIZE);
    }
    if (run_slow_s_variants) {
        memcpy(bad_sk96, sk96, sizeof(sk96));
        vg_make_mem_undefined(&bad_sk96[64], 32U);
        areion_pq_faest_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), NULL);
        check_bytes_eq("FAEST-256f Valgrind undefined sk[64..95] isolation",
                       mut_sig, ref_det, AREION_PQ_FAEST256F_SIG_SIZE);
        vg_make_mem_defined(&bad_sk96[64], 32U);
    }

    /* 3. FAEST-EM2-256f (+ TIMECOP tail taint isolation) */
    areion_pq_faest_em2_keygen256f(pk64, sk96, seed64);
    areion_pq_faest_em2_sign256f(ref_det, sk96, msg, sizeof(msg), NULL);
    check_true("FAEST-EM2-256f ref verify",
               areion_pq_faest_em2_verify256f(pk64, msg, sizeof(msg), ref_det) == 1);
    for (mode = 0; mode < max_modes; mode++) {
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, mode);
        areion_pq_faest_em2_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), NULL);
        check_bytes_eq("FAEST-EM2-256f corrupted sk tail det invariant",
                       mut_sig, ref_det, AREION_PQ_FAEST_EM2_256F_SIG_SIZE);
        if (mode == 0) {
            memcpy(&bad_pk64[0], &pk64[0], 32U);
            memcpy(&bad_pk64[32], &bad_sk96[64], 32U);
            check_true("FAEST-EM2-256f corrupted sk tail reject bad pk",
                       areion_pq_faest_em2_verify256f(bad_pk64, msg, sizeof(msg), mut_sig) == 0);
        }
    }
    for (q = 0; q < max_queries; q++) {
        areion_pq_faest_em2_sign256f(ref_hedged, sk96, msg, sizeof(msg), opts32[q]);
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, q + 2);
        areion_pq_faest_em2_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), opts32[q]);
        check_bytes_eq("FAEST-EM2-256f corrupted sk tail multi-query hedged invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST_EM2_256F_SIG_SIZE);
    }
    if (run_slow_s_variants) {
        memcpy(bad_sk96, sk96, sizeof(sk96));
        vg_make_mem_undefined(&bad_sk96[64], 32U);
        areion_pq_faest_em2_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), NULL);
        check_bytes_eq("FAEST-EM2-256f Valgrind undefined sk[64..95] isolation",
                       mut_sig, ref_det, AREION_PQ_FAEST_EM2_256F_SIG_SIZE);
        vg_make_mem_defined(&bad_sk96[64], 32U);

        /* 4. FAEST-128s, FAEST-256s, FAEST-EM2-256s */
        areion_pq_faest_keygen128s(pk48, sk64, seed32);
        areion_pq_faest_sign128s(ref_hedged, sk64, msg, sizeof(msg), opts16[0]);
        corrupt_sk_cpub_tail(bad_sk64, sk64, 32U, 4);
        areion_pq_faest_sign128s(mut_sig, bad_sk64, msg, sizeof(msg), opts16[0]);
        check_bytes_eq("FAEST-128s corrupted sk tail invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST128S_SIG_SIZE);
        check_true("FAEST-128s corrupted sk tail verify true pk",
                   areion_pq_faest_verify128s(pk48, msg, sizeof(msg), mut_sig) == 1);

        areion_pq_faest_keygen256s(pk64, sk96, seed64);
        areion_pq_faest_sign256s(ref_hedged, sk96, msg, sizeof(msg), opts32[0]);
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, 4);
        areion_pq_faest_sign256s(mut_sig, bad_sk96, msg, sizeof(msg), opts32[0]);
        check_bytes_eq("FAEST-256s corrupted sk tail invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST256S_SIG_SIZE);
        check_true("FAEST-256s corrupted sk tail verify true pk",
                   areion_pq_faest_verify256s(pk64, msg, sizeof(msg), mut_sig) == 1);

        areion_pq_faest_em2_keygen256s(pk64, sk96, seed64);
        areion_pq_faest_em2_sign256s(ref_hedged, sk96, msg, sizeof(msg), opts32[0]);
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, 4);
        areion_pq_faest_em2_sign256s(mut_sig, bad_sk96, msg, sizeof(msg), opts32[0]);
        check_bytes_eq("FAEST-EM2-256s corrupted sk tail invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST_EM2_256S_SIG_SIZE);
        check_true("FAEST-EM2-256s corrupted sk tail verify true pk",
                   areion_pq_faest_em2_verify256s(pk64, msg, sizeof(msg), mut_sig) == 1);
    }

    /* 5. FAEST-ASURA-128f (+ PQClean + SUPERCOP + TIMECOP tail taint isolation) */
    areion_pq_faest_asura_keygen128f(pk48, sk64, seed32);
    areion_pq_faest_asura_sign128f(ref_det, sk64, msg, sizeof(msg), NULL);
    check_true("FAEST-ASURA-128f ref verify",
               areion_pq_faest_asura_verify128f(pk48, msg, sizeof(msg), ref_det) == 1);
    for (mode = 0; mode < max_modes; mode++) {
        corrupt_sk_cpub_tail(bad_sk64, sk64, 32U, mode);
        areion_pq_faest_asura_sign128f(mut_sig, bad_sk64, msg, sizeof(msg), NULL);
        check_bytes_eq("FAEST-ASURA-128f corrupted sk tail det invariant",
                       mut_sig, ref_det, AREION_PQ_FAEST_ASURA128F_SIG_SIZE);
        if (mode == 0) {
            memcpy(&bad_pk48[0], &pk48[0], 16U);
            memcpy(&bad_pk48[16], &bad_sk64[32], 32U);
            check_true("FAEST-ASURA-128f corrupted sk tail reject bad pk",
                       areion_pq_faest_asura_verify128f(bad_pk48, msg, sizeof(msg), mut_sig) == 0);

            g_failures += PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_signature(
                mut_sig, &pq_siglen, msg, sizeof(msg), bad_sk64);
            check_true("PQClean FAEST-ASURA-128f corrupted sk tail verify",
                       PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_verify(
                           mut_sig, pq_siglen, msg, sizeof(msg), pk48) == 0);

            g_failures += supercop_faest_asura128f_sign(sm_mut, &smlen, msg, sizeof(msg), bad_sk64);
            check_true("SUPERCOP FAEST-ASURA-128f corrupted sk tail verify",
                       areion_pq_faest_asura_verify128f(pk48, msg, sizeof(msg), sm_mut) == 1);
        }
    }
    for (q = 0; q < max_queries; q++) {
        areion_pq_faest_asura_sign128f(ref_hedged, sk64, msg, sizeof(msg), opts16[q]);
        corrupt_sk_cpub_tail(bad_sk64, sk64, 32U, q + 2);
        areion_pq_faest_asura_sign128f(mut_sig, bad_sk64, msg, sizeof(msg), opts16[q]);
        check_bytes_eq("FAEST-ASURA-128f corrupted sk tail multi-query hedged invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST_ASURA128F_SIG_SIZE);
    }
    memcpy(bad_sk64, sk64, sizeof(sk64));
    vg_make_mem_undefined(&bad_sk64[32], 32U);
    areion_pq_faest_asura_sign128f(mut_sig, bad_sk64, msg, sizeof(msg), NULL);
    check_bytes_eq("FAEST-ASURA-128f Valgrind undefined sk[32..63] isolation",
                   mut_sig, ref_det, AREION_PQ_FAEST_ASURA128F_SIG_SIZE);
    vg_make_mem_defined(&bad_sk64[32], 32U);

    /* 6. FAEST-ASURA-256f (+ PQClean + TIMECOP tail taint isolation) */
    areion_pq_faest_asura_keygen256f(pk64, sk96, seed64);
    areion_pq_faest_asura_sign256f(ref_det, sk96, msg, sizeof(msg), NULL);
    check_true("FAEST-ASURA-256f ref verify",
               areion_pq_faest_asura_verify256f(pk64, msg, sizeof(msg), ref_det) == 1);
    for (mode = 0; mode < max_modes; mode++) {
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, mode);
        areion_pq_faest_asura_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), NULL);
        check_bytes_eq("FAEST-ASURA-256f corrupted sk tail det invariant",
                       mut_sig, ref_det, AREION_PQ_FAEST_ASURA256F_SIG_SIZE);
        if (mode == 0) {
            memcpy(&bad_pk64[0], &pk64[0], 32U);
            memcpy(&bad_pk64[32], &bad_sk96[64], 32U);
            check_true("FAEST-ASURA-256f corrupted sk tail reject bad pk",
                       areion_pq_faest_asura_verify256f(bad_pk64, msg, sizeof(msg), mut_sig) == 0);

            g_failures += PQCLEAN_FAESTASURA256F_CLEAN_crypto_sign_signature(
                mut_sig, &pq_siglen, msg, sizeof(msg), bad_sk96);
            check_true("PQClean FAEST-ASURA-256f corrupted sk tail verify",
                       PQCLEAN_FAESTASURA256F_CLEAN_crypto_sign_verify(
                           mut_sig, pq_siglen, msg, sizeof(msg), pk64) == 0);
        }
    }
    for (q = 0; q < max_queries; q++) {
        areion_pq_faest_asura_sign256f(ref_hedged, sk96, msg, sizeof(msg), opts32[q]);
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, q + 2);
        areion_pq_faest_asura_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), opts32[q]);
        check_bytes_eq("FAEST-ASURA-256f corrupted sk tail multi-query hedged invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST_ASURA256F_SIG_SIZE);
    }
    if (run_slow_s_variants) {
        memcpy(bad_sk96, sk96, sizeof(sk96));
        vg_make_mem_undefined(&bad_sk96[64], 32U);
        areion_pq_faest_asura_sign256f(mut_sig, bad_sk96, msg, sizeof(msg), NULL);
        check_bytes_eq("FAEST-ASURA-256f Valgrind undefined sk[64..95] isolation",
                       mut_sig, ref_det, AREION_PQ_FAEST_ASURA256F_SIG_SIZE);
        vg_make_mem_defined(&bad_sk96[64], 32U);

        areion_pq_faest_asura_keygen128s(pk48, sk64, seed32);
        areion_pq_faest_asura_sign128s(ref_hedged, sk64, msg, sizeof(msg), opts16[0]);
        corrupt_sk_cpub_tail(bad_sk64, sk64, 32U, 4);
        areion_pq_faest_asura_sign128s(mut_sig, bad_sk64, msg, sizeof(msg), opts16[0]);
        check_bytes_eq("FAEST-ASURA-128s corrupted sk tail invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST_ASURA128S_SIG_SIZE);
        check_true("FAEST-ASURA-128s corrupted sk tail verify true pk",
                   areion_pq_faest_asura_verify128s(pk48, msg, sizeof(msg), mut_sig) == 1);

        areion_pq_faest_asura_keygen256s(pk64, sk96, seed64);
        areion_pq_faest_asura_sign256s(ref_hedged, sk96, msg, sizeof(msg), opts32[0]);
        corrupt_sk_cpub_tail(bad_sk96, sk96, 64U, 4);
        areion_pq_faest_asura_sign256s(mut_sig, bad_sk96, msg, sizeof(msg), opts32[0]);
        check_bytes_eq("FAEST-ASURA-256s corrupted sk tail invariant",
                       mut_sig, ref_hedged, AREION_PQ_FAEST_ASURA256S_SIG_SIZE);
        check_true("FAEST-ASURA-256s corrupted sk tail verify true pk",
                   areion_pq_faest_asura_verify256s(pk64, msg, sizeof(msg), mut_sig) == 1);
    }

    areion_pq_zeroize(sk64, sizeof(sk64));
    areion_pq_zeroize(bad_sk64, sizeof(bad_sk64));
    areion_pq_zeroize(sk96, sizeof(sk96));
    areion_pq_zeroize(bad_sk96, sizeof(bad_sk96));
}

static void test_faest_cross_profile_domain_separation(void) {
    uint8_t raw_seed64[64], msg[37], zero_opt16[16], zero_opt32[32];
    uint8_t raw_sk64[64], raw_sk96[96];
    uint8_t pk_areion48[48], tmp_pk48[48], tmp_sk64[64], pk_asura48[48];
    uint8_t pk_areion64[64], tmp_pk64[64], tmp_sk96[96], pk_em2_64[64], pk_asura64[64];
    uint8_t salts128[4][32], salts256[6][32], all_salts[10][32];
    static uint8_t sig_null[AREION_PQ_FAEST_EM2_256F_SIG_SIZE];
    static uint8_t sig_zero[AREION_PQ_FAEST_EM2_256F_SIG_SIZE];
    size_t i, j;

    fill_pattern(raw_seed64, sizeof(raw_seed64), 0x5CU);
    fill_pattern(msg, sizeof(msg), 0x7EU);
    memset(zero_opt16, 0, sizeof(zero_opt16));
    memset(zero_opt32, 0, sizeof(zero_opt32));

    /* Derive canonical public keys for each OWF family from identical seed material. */
    areion_pq_faest_keygen128f(pk_areion48, raw_sk64, raw_seed64);
    areion_pq_faest_keygen128s(tmp_pk48, tmp_sk64, raw_seed64);
    check_bytes_eq("FAEST-Areion-128s/f shared OWF pk", tmp_pk48, pk_areion48, 48U);
    areion_pq_faest_asura_keygen128f(pk_asura48, tmp_sk64, raw_seed64);
    areion_pq_faest_asura_keygen128s(tmp_pk48, tmp_sk64, raw_seed64);
    check_bytes_eq("FAEST-ASURA-128s/f shared OWF pk", tmp_pk48, pk_asura48, 48U);

    areion_pq_faest_keygen256f(pk_areion64, raw_sk96, raw_seed64);
    areion_pq_faest_keygen256s(tmp_pk64, tmp_sk96, raw_seed64);
    check_bytes_eq("FAEST-Areion-256s/f shared OWF pk", tmp_pk64, pk_areion64, 64U);
    areion_pq_faest_em2_keygen256f(pk_em2_64, tmp_sk96, raw_seed64);
    areion_pq_faest_em2_keygen256s(tmp_pk64, tmp_sk96, raw_seed64);
    check_bytes_eq("FAEST-Areion-EM2-256s/f shared OWF pk", tmp_pk64, pk_em2_64, 64U);
    areion_pq_faest_asura_keygen256f(pk_asura64, tmp_sk96, raw_seed64);
    areion_pq_faest_asura_keygen256s(tmp_pk64, tmp_sk96, raw_seed64);
    check_bytes_eq("FAEST-ASURA-256s/f shared OWF pk", tmp_pk64, pk_asura64, 64U);

    /*
     * 1. Category-1 profiles (128s, 128f, ASURA-128s, ASURA-128f) under identical raw_sk64,
     *    identical msg, and both opt_rand = NULL and explicit all-zero opt_rand.
     */
    areion_pq_faest_sign128s(sig_null, raw_sk64, msg, sizeof(msg), NULL);
    areion_pq_faest_sign128s(sig_zero, raw_sk64, msg, sizeof(msg), zero_opt16);
    check_bytes_eq("FAEST-Areion-128s opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST128S_SIG_SIZE);
    check_true("FAEST-Areion-128s domain-sep verify",
               areion_pq_faest_verify128s(pk_areion48, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts128[0], sig_null, 32U);

    areion_pq_faest_sign128f(sig_null, raw_sk64, msg, sizeof(msg), NULL);
    areion_pq_faest_sign128f(sig_zero, raw_sk64, msg, sizeof(msg), zero_opt16);
    check_bytes_eq("FAEST-Areion-128f opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST128F_SIG_SIZE);
    check_true("FAEST-Areion-128f domain-sep verify",
               areion_pq_faest_verify128f(pk_areion48, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts128[1], sig_null, 32U);

    areion_pq_faest_asura_sign128s(sig_null, raw_sk64, msg, sizeof(msg), NULL);
    areion_pq_faest_asura_sign128s(sig_zero, raw_sk64, msg, sizeof(msg), zero_opt16);
    check_bytes_eq("FAEST-ASURA-128s opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST_ASURA128S_SIG_SIZE);
    check_true("FAEST-ASURA-128s domain-sep verify",
               areion_pq_faest_asura_verify128s(pk_asura48, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts128[2], sig_null, 32U);

    areion_pq_faest_asura_sign128f(sig_null, raw_sk64, msg, sizeof(msg), NULL);
    areion_pq_faest_asura_sign128f(sig_zero, raw_sk64, msg, sizeof(msg), zero_opt16);
    check_bytes_eq("FAEST-ASURA-128f opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST_ASURA128F_SIG_SIZE);
    check_true("FAEST-ASURA-128f domain-sep verify",
               areion_pq_faest_asura_verify128f(pk_asura48, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts128[3], sig_null, 32U);

    for (i = 0U; i < 4U; i++) {
        for (j = i + 1U; j < 4U; j++) {
            check_true("Category-1 FAEST cross-profile 32B salts pairwise distinct",
                       memcmp(salts128[i], salts128[j], 32U) != 0);
        }
        memcpy(all_salts[i], salts128[i], 32U);
    }

    /*
     * 2. Category-5 profiles (256s, 256f, EM2-256s, EM2-256f, ASURA-256s, ASURA-256f)
     *    under identical raw_sk96, identical msg, and both opt_rand = NULL and zero_opt32.
     */
    areion_pq_faest_sign256s(sig_null, raw_sk96, msg, sizeof(msg), NULL);
    areion_pq_faest_sign256s(sig_zero, raw_sk96, msg, sizeof(msg), zero_opt32);
    check_bytes_eq("FAEST-Areion-256s opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST256S_SIG_SIZE);
    check_true("FAEST-Areion-256s domain-sep verify",
               areion_pq_faest_verify256s(pk_areion64, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts256[0], sig_null, 32U);

    areion_pq_faest_sign256f(sig_null, raw_sk96, msg, sizeof(msg), NULL);
    areion_pq_faest_sign256f(sig_zero, raw_sk96, msg, sizeof(msg), zero_opt32);
    check_bytes_eq("FAEST-Areion-256f opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST256F_SIG_SIZE);
    check_true("FAEST-Areion-256f domain-sep verify",
               areion_pq_faest_verify256f(pk_areion64, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts256[1], sig_null, 32U);

    areion_pq_faest_em2_sign256s(sig_null, raw_sk96, msg, sizeof(msg), NULL);
    areion_pq_faest_em2_sign256s(sig_zero, raw_sk96, msg, sizeof(msg), zero_opt32);
    check_bytes_eq("FAEST-Areion-EM2-256s opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST_EM2_256S_SIG_SIZE);
    check_true("FAEST-Areion-EM2-256s domain-sep verify",
               areion_pq_faest_em2_verify256s(pk_em2_64, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts256[2], sig_null, 32U);

    areion_pq_faest_em2_sign256f(sig_null, raw_sk96, msg, sizeof(msg), NULL);
    areion_pq_faest_em2_sign256f(sig_zero, raw_sk96, msg, sizeof(msg), zero_opt32);
    check_bytes_eq("FAEST-Areion-EM2-256f opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST_EM2_256F_SIG_SIZE);
    check_true("FAEST-Areion-EM2-256f domain-sep verify",
               areion_pq_faest_em2_verify256f(pk_em2_64, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts256[3], sig_null, 32U);

    areion_pq_faest_asura_sign256s(sig_null, raw_sk96, msg, sizeof(msg), NULL);
    areion_pq_faest_asura_sign256s(sig_zero, raw_sk96, msg, sizeof(msg), zero_opt32);
    check_bytes_eq("FAEST-ASURA-256s opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST_ASURA256S_SIG_SIZE);
    check_true("FAEST-ASURA-256s domain-sep verify",
               areion_pq_faest_asura_verify256s(pk_asura64, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts256[4], sig_null, 32U);

    areion_pq_faest_asura_sign256f(sig_null, raw_sk96, msg, sizeof(msg), NULL);
    areion_pq_faest_asura_sign256f(sig_zero, raw_sk96, msg, sizeof(msg), zero_opt32);
    check_bytes_eq("FAEST-ASURA-256f opt_rand=NULL == zero_opt",
                   sig_null, sig_zero, AREION_PQ_FAEST_ASURA256F_SIG_SIZE);
    check_true("FAEST-ASURA-256f domain-sep verify",
               areion_pq_faest_asura_verify256f(pk_asura64, msg, sizeof(msg), sig_null) == 1);
    memcpy(salts256[5], sig_null, 32U);

    for (i = 0U; i < 6U; i++) {
        for (j = i + 1U; j < 6U; j++) {
            check_true("Category-5 FAEST cross-profile 32B salts pairwise distinct",
                       memcmp(salts256[i], salts256[j], 32U) != 0);
        }
        memcpy(all_salts[4U + i], salts256[i], 32U);
    }

    for (i = 0U; i < 10U; i++) {
        for (j = i + 1U; j < 10U; j++) {
            check_true("All 10 FAEST profiles 32B salts pairwise distinct",
                       memcmp(all_salts[i], all_salts[j], 32U) != 0);
        }
    }

    areion_pq_zeroize(raw_seed64, sizeof(raw_seed64));
    areion_pq_zeroize(raw_sk64, sizeof(raw_sk64));
    areion_pq_zeroize(tmp_sk64, sizeof(tmp_sk64));
    areion_pq_zeroize(raw_sk96, sizeof(raw_sk96));
    areion_pq_zeroize(tmp_sk96, sizeof(tmp_sk96));
}

static uint64_t dudect_ticks(void) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    uint32_t lo = 0U, hi = 0U;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32U) | (uint64_t)lo;
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
    uint64_t v = 0U;
    __asm__ __volatile__("mrs %0, cntvct_el0" : "=r"(v));
    return v;
#else
    return (uint64_t)clock();
#endif
}

static double dudect_sqrt(double x) {
    double g;
    int i;
    if (x <= 0.0) {
        return 0.0;
    }
    g = x;
    for (i = 0; i < 30; i++) {
        g = 0.5 * (g + x / g);
    }
    return g;
}

typedef struct {
    double mean[2];
    double m2[2];
    double n[2];
} dudect_ctx_t;

static void dudect_push(dudect_ctx_t *ctx, size_t cls, double val) {
    double delta;
    ctx->n[cls] += 1.0;
    delta = val - ctx->mean[cls];
    ctx->mean[cls] += delta / ctx->n[cls];
    ctx->m2[cls] += delta * (val - ctx->mean[cls]);
}

static double dudect_t_stat(const dudect_ctx_t *ctx) {
    double var0, var1, denom, diff;
    if (ctx->n[0] < 2.0 || ctx->n[1] < 2.0) {
        return 0.0;
    }
    var0 = ctx->m2[0] / (ctx->n[0] - 1.0);
    var1 = ctx->m2[1] / (ctx->n[1] - 1.0);
    denom = dudect_sqrt(var0 / ctx->n[0] + var1 / ctx->n[1]);
    if (denom <= 0.0) {
        return 0.0;
    }
    diff = ctx->mean[0] - ctx->mean[1];
    return (diff < 0.0) ? -diff / denom : diff / denom;
}

static void test_dudect_timing(int extended) {
    dudect_ctx_t st_wit = {{0.0, 0.0}, {0.0, 0.0}, {0.0, 0.0}};
    dudect_ctx_t st_gf128 = {{0.0, 0.0}, {0.0, 0.0}, {0.0, 0.0}};
    dudect_ctx_t st_siv = {{0.0, 0.0}, {0.0, 0.0}, {0.0, 0.0}};
    uint8_t m[32], k1[32], k2[32], c[32], w[288];
    uint8_t a16[64], b16[64], chi16[16], out16[16];
    uint8_t siv_key[128], siv_nonce[32], siv_pt[64], siv_ct[64], siv_tag[32];
    size_t samples = extended ? 10000U : 128U;
    uint32_t prng = 0x9E3779B9U;
    size_t s, i;

    memset(siv_key, 0x33, sizeof(siv_key));
    memset(siv_nonce, 0x55, sizeof(siv_nonce));
    memset(chi16, 0x77, sizeof(chi16));

    for (s = 0U; s < samples; s++) {
        size_t cls = (size_t)(prng & 1U);
        uint64_t t0, t1;
        prng ^= prng << 13U;
        prng ^= prng >> 17U;
        prng ^= prng << 5U;

        if (cls == 0U) {
            memset(m, 0, sizeof(m));
            memset(k1, 0, sizeof(k1));
            memset(k2, 0, sizeof(k2));
            memset(a16, 0, sizeof(a16));
            memset(b16, 0, sizeof(b16));
            memset(siv_pt, 0, sizeof(siv_pt));
        } else {
            for (i = 0U; i < 32U; i++) {
                prng = prng * 1664525U + 1013904223U;
                m[i] = (uint8_t)(prng >> 24U);
                k1[i] = (uint8_t)(prng >> 16U);
                k2[i] = (uint8_t)(prng >> 8U);
            }
            for (i = 0U; i < 64U; i++) {
                prng = prng * 1664525U + 1013904223U;
                a16[i] = (uint8_t)(prng >> 24U);
                b16[i] = (uint8_t)(prng >> 16U);
                siv_pt[i] = (uint8_t)(prng >> 8U);
            }
        }

        t0 = dudect_ticks();
        for (i = 0U; i < 4U; i++) {
            areion_pq_extract_witness256(c, w, m, k1, k2);
        }
        t1 = dudect_ticks();
        dudect_push(&st_wit, cls, (double)(t1 - t0));

        t0 = dudect_ticks();
        for (i = 0U; i < 8U; i++) {
            areion_pq_gf128_polymac(out16, a16, b16, 4U, chi16);
        }
        t1 = dudect_ticks();
        dudect_push(&st_gf128, cls, (double)(t1 - t0));

        t0 = dudect_ticks();
        for (i = 0U; i < 2U; i++) {
            areion_pq_tem2_siv_encrypt(siv_ct, siv_tag, siv_key, siv_nonce, NULL, 0U, siv_pt, 64U);
        }
        t1 = dudect_ticks();
        dudect_push(&st_siv, cls, (double)(t1 - t0));

        g_bench_sink = (uint8_t)((uint32_t)g_bench_sink ^ (uint32_t)c[0] ^ (uint32_t)out16[0] ^ (uint32_t)siv_ct[0]);
    }

    if (extended) {
        printf("dudect Welch t-test [%s, N=%u]:\n", areion_pq_tier(), (unsigned)samples);
        printf("  ExtractWitness256 : |t| = %.2f\n", dudect_t_stat(&st_wit));
        printf("  GF128PolyMAC      : |t| = %.2f\n", dudect_t_stat(&st_gf128));
        printf("  TEM2SIVEncrypt    : |t| = %.2f\n", dudect_t_stat(&st_siv));
    }
    areion_pq_zeroize(k1, sizeof(k1));
    areion_pq_zeroize(k2, sizeof(k2));
    areion_pq_zeroize(w, sizeof(w));
    areion_pq_zeroize(siv_key, sizeof(siv_key));
}

/* =========================================================================
 * 8. Benchmark Suite (--bench)
 * ========================================================================= */

#define AREION_PQ_BENCH_OP(label, bytes_per_op, min_iters, call_expr) \
    do { \
        size_t iters_ = (min_iters); \
        double secs_ = 0.0; \
        for (;;) { \
            size_t i_; \
            clock_t t0_ = clock(); \
            for (i_ = 0U; i_ < iters_; i_++) { \
                call_expr; \
            } \
            clock_t t1_ = clock(); \
            secs_ = (double)(t1_ - t0_) / (double)CLOCKS_PER_SEC; \
            if (secs_ >= 0.05 || iters_ >= (1U << 26U)) { \
                break; \
            } \
            if (secs_ < 0.005) { \
                iters_ *= 8U; \
            } else { \
                iters_ *= 2U; \
            } \
        } \
        if (secs_ > 0.0) { \
            double ns_per_op_ = (secs_ * 1e9) / (double)iters_; \
            double mb_per_s_ = ((double)iters_ * (double)(bytes_per_op) / 1e6) / secs_; \
            printf("  %-28s : %8.1f MB/s (%10.2f ns/op)\n", (label), mb_per_s_, ns_per_op_); \
        } \
    } while (0)

static areion_pq_tier_t bench_fastest_supported_tier(void) {
    if (areion_pq_tier_supported(AREION_PQ_TIER_AVX512)) {
        return AREION_PQ_TIER_AVX512;
    }
    if (areion_pq_tier_supported(AREION_PQ_TIER_VAESAVX2)) {
        return AREION_PQ_TIER_VAESAVX2;
    }
    if (areion_pq_tier_supported(AREION_PQ_TIER_VEX)) {
        return AREION_PQ_TIER_VEX;
    }
    if (areion_pq_tier_supported(AREION_PQ_TIER_AESNI)) {
        return AREION_PQ_TIER_AESNI;
    }
    if (areion_pq_tier_supported(AREION_PQ_TIER_ARM64)) {
        return AREION_PQ_TIER_ARM64;
    }
    return AREION_PQ_TIER_PUREC;
}

static void run_benchmarks(void) {
    static uint8_t sig_buf[50000];
    uint8_t m32[32] = {0}, k1[32] = {0}, k2[32] = {0}, c32[32] = {0};
    uint8_t w288[288] = {0}, w352[352] = {0}, w576[576] = {0};
    uint8_t poly_a[16][16] = {{0}}, poly_b[16][16] = {{0}}, chi16[16] = {1U};
    uint8_t adrs4[4][32] = {{0}}, m4_16[4][16] = {{0}}, m4_32[4][32] = {{0}}, out4_16[4][16], out4_32[4][32];
    uint8_t seed32[32] = {0}, seed48[48] = {0}, seed64[64] = {0}, seed96[96] = {0};
    uint8_t opt16[16] = {0}, opt32[32] = {0};
    const uint8_t msg32[32] = {0};
    uint8_t pk48[48], sk64[64], pk64[64], sk96[96], pk32[32], sk128[128];
    uint8_t siv_key[128] = {0}, siv_nonce[32] = {0};
    const uint8_t siv_ad[64] = {0};
    uint8_t siv_pt[4096] = {0}, siv_ct[4096] = {0}, siv_tag[32] = {0};
    uint8_t kdf_out[1024] = {0};

    printf("Benchmarking active tier: %s\n", areion_pq_tier());

    AREION_PQ_BENCH_OP("GF128Mul", 16U, 65536U, areion_pq_gf128_mul(c32, m32, k1));
    AREION_PQ_BENCH_OP("GF128PolyMAC_16", 256U, 16384U,
                       areion_pq_gf128_polymac(c32, &poly_a[0][0], &poly_b[0][0], 16U, chi16));
    AREION_PQ_BENCH_OP("ExtractWitness256", 288U, 16384U,
                       areion_pq_extract_witness256(c32, w288, m32, k1, k2));
    AREION_PQ_BENCH_OP("VerifyWitness256", 288U, 16384U,
                       g_bench_sink ^= (uint8_t)areion_pq_verify_witness256(m32, c32, k1, k2, w288));
    AREION_PQ_BENCH_OP("ExtractWitnessEM2_256", 576U, 8192U,
                       areion_pq_extract_witness_em2_256(c32, w576, m32, k1, k2));
    AREION_PQ_BENCH_OP("VerifyWitnessEM2_256", 576U, 8192U,
                       g_bench_sink ^= (uint8_t)areion_pq_verify_witness_em2_256(m32, c32, k1, k2, w576));
    AREION_PQ_BENCH_OP("ExtractWitnessAsura256", 352U, 16384U,
                       areion_pq_extract_witness_asura256(c32, w352, m32, k1, k2));
    AREION_PQ_BENCH_OP("VerifyWitnessAsura256", 352U, 16384U,
                       g_bench_sink ^= (uint8_t)areion_pq_verify_witness_asura256(m32, c32, k1, k2, w352));

    areion_pq_faest_keygen128f(pk48, sk64, seed32);
    AREION_PQ_BENCH_OP("FAEST_128f_Sign", AREION_PQ_FAEST128F_SIG_SIZE, 4U,
                       areion_pq_faest_sign128f(sig_buf, sk64, msg32, 32U, opt16));
    AREION_PQ_BENCH_OP("FAEST_128f_Verify", AREION_PQ_FAEST128F_SIG_SIZE, 4U,
                       g_bench_sink ^= (uint8_t)areion_pq_faest_verify128f(pk48, msg32, 32U, sig_buf));

    areion_pq_faest_keygen256f(pk64, sk96, seed64);
    AREION_PQ_BENCH_OP("FAEST_256f_Sign", AREION_PQ_FAEST256F_SIG_SIZE, 2U,
                       areion_pq_faest_sign256f(sig_buf, sk96, msg32, 32U, opt32));
    AREION_PQ_BENCH_OP("FAEST_256f_Verify", AREION_PQ_FAEST256F_SIG_SIZE, 2U,
                       g_bench_sink ^= (uint8_t)areion_pq_faest_verify256f(pk64, msg32, 32U, sig_buf));

    areion_pq_faest_em2_keygen256f(pk64, sk96, seed64);
    AREION_PQ_BENCH_OP("FAEST_EM2_256f_Sign", AREION_PQ_FAEST_EM2_256F_SIG_SIZE, 2U,
                       areion_pq_faest_em2_sign256f(sig_buf, sk96, msg32, 32U, opt32));
    AREION_PQ_BENCH_OP("FAEST_EM2_256f_Verify", AREION_PQ_FAEST_EM2_256F_SIG_SIZE, 2U,
                       g_bench_sink ^= (uint8_t)areion_pq_faest_em2_verify256f(pk64, msg32, 32U, sig_buf));

    areion_pq_faest_asura_keygen128s(pk48, sk64, seed32);
    AREION_PQ_BENCH_OP("FAEST_ASURA_128s_Sign", AREION_PQ_FAEST_ASURA128S_SIG_SIZE, 1U,
                       areion_pq_faest_asura_sign128s(sig_buf, sk64, msg32, 32U, opt16));
    AREION_PQ_BENCH_OP("FAEST_ASURA_128s_Verify", AREION_PQ_FAEST_ASURA128S_SIG_SIZE, 2U,
                       g_bench_sink ^= (uint8_t)areion_pq_faest_asura_verify128s(pk48, msg32, 32U, sig_buf));

    areion_pq_faest_asura_keygen128f(pk48, sk64, seed32);
    AREION_PQ_BENCH_OP("FAEST_ASURA_128f_Sign", AREION_PQ_FAEST_ASURA128F_SIG_SIZE, 4U,
                       areion_pq_faest_asura_sign128f(sig_buf, sk64, msg32, 32U, opt16));
    AREION_PQ_BENCH_OP("FAEST_ASURA_128f_Verify", AREION_PQ_FAEST_ASURA128F_SIG_SIZE, 4U,
                       g_bench_sink ^= (uint8_t)areion_pq_faest_asura_verify128f(pk48, msg32, 32U, sig_buf));

    areion_pq_faest_asura_keygen256s(pk64, sk96, seed64);
    AREION_PQ_BENCH_OP("FAEST_ASURA_256s_Sign", AREION_PQ_FAEST_ASURA256S_SIG_SIZE, 1U,
                       areion_pq_faest_asura_sign256s(sig_buf, sk96, msg32, 32U, opt32));
    AREION_PQ_BENCH_OP("FAEST_ASURA_256s_Verify", AREION_PQ_FAEST_ASURA256S_SIG_SIZE, 1U,
                       g_bench_sink ^= (uint8_t)areion_pq_faest_asura_verify256s(pk64, msg32, 32U, sig_buf));

    areion_pq_faest_asura_keygen256f(pk64, sk96, seed64);
    AREION_PQ_BENCH_OP("FAEST_ASURA_256f_Sign", AREION_PQ_FAEST_ASURA256F_SIG_SIZE, 2U,
                       areion_pq_faest_asura_sign256f(sig_buf, sk96, msg32, 32U, opt32));
    AREION_PQ_BENCH_OP("FAEST_ASURA_256f_Verify", AREION_PQ_FAEST_ASURA256F_SIG_SIZE, 2U,
                       g_bench_sink ^= (uint8_t)areion_pq_faest_asura_verify256f(pk64, msg32, 32U, sig_buf));

    areion_pq_slhdsa_keygen128f(pk32, sk64, seed48);
    AREION_PQ_BENCH_OP("SLH_DSA_128f_Sign", AREION_PQ_SLHDSA128F_SIG_SIZE, 4U,
                       areion_pq_slhdsa_sign128f(sig_buf, sk64, msg32, 32U, opt16));
    AREION_PQ_BENCH_OP("SLH_DSA_128f_Verify", AREION_PQ_SLHDSA128F_SIG_SIZE, 16U,
                       g_bench_sink ^= (uint8_t)areion_pq_slhdsa_verify128f(pk32, msg32, 32U, sig_buf));

    areion_pq_slhdsa_keygen256f(pk64, sk128, seed96);
    AREION_PQ_BENCH_OP("SLH_DSA_256f_Sign", AREION_PQ_SLHDSA256F_SIG_SIZE, 2U,
                       areion_pq_slhdsa_sign256f(sig_buf, sk128, msg32, 32U, opt32));
    AREION_PQ_BENCH_OP("SLH_DSA_256f_Verify", AREION_PQ_SLHDSA256F_SIG_SIZE, 8U,
                       g_bench_sink ^= (uint8_t)areion_pq_slhdsa_verify256f(pk64, msg32, 32U, sig_buf));

    areion_pq_slhdsa_tem_keygen256f(pk64, sk128, seed96);
    AREION_PQ_BENCH_OP("SLH_DSA_TEM256f_Sign", AREION_PQ_SLHDSA_TEM256F_SIG_SIZE, 2U,
                       areion_pq_slhdsa_tem_sign256f(sig_buf, sk128, msg32, 32U, opt32));
    AREION_PQ_BENCH_OP("SLH_DSA_TEM256f_Verify", AREION_PQ_SLHDSA_TEM256F_SIG_SIZE, 8U,
                       g_bench_sink ^= (uint8_t)areion_pq_slhdsa_tem_verify256f(pk64, msg32, 32U, sig_buf));

    AREION_PQ_BENCH_OP("SLH_F_ASURA_128", 16U, 16384U,
                       areion_pq_slh_f_asura128(c32, k1, adrs4[0], m32));
    AREION_PQ_BENCH_OP("SLH_F_ASURA_128x4", 64U, 8192U,
                       areion_pq_slh_f_asura128x4(out4_16, k1, adrs4, m4_16));
    AREION_PQ_BENCH_OP("SLH_F_ASURA_256", 32U, 16384U,
                       areion_pq_slh_f_asura256(c32, k1, adrs4[0], m32));
    AREION_PQ_BENCH_OP("SLH_F_ASURA_256x4", 128U, 8192U,
                       areion_pq_slh_f_asura256x4(out4_32, k1, adrs4, m4_32));

    areion_pq_slhdsa_asura_keygen128f(pk32, sk64, seed48);
    AREION_PQ_BENCH_OP("SLH_DSA_ASURA_128f_Sign", AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE, 4U,
                       areion_pq_slhdsa_asura_sign128f(sig_buf, sk64, msg32, 32U, opt16));
    AREION_PQ_BENCH_OP("SLH_DSA_ASURA_128f_Verify", AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE, 16U,
                       g_bench_sink ^= (uint8_t)areion_pq_slhdsa_asura_verify128f(pk32, msg32, 32U, sig_buf));

    if (strcmp(areion_pq_tier(), "purec") != 0) {
        areion_pq_slhdsa_asura_keygen128s(pk32, sk64, seed48);
        AREION_PQ_BENCH_OP("SLH_DSA_ASURA_128s_Sign", AREION_PQ_SLHDSA_ASURA128S_SIG_SIZE, 1U,
                           areion_pq_slhdsa_asura_sign128s(sig_buf, sk64, msg32, 32U, opt16));
    } else {
        areion_pq_tier_t fast_t = bench_fastest_supported_tier();
        (void)areion_pq_set_tier_code(fast_t);
        areion_pq_slhdsa_asura_keygen128s(pk32, sk64, seed48);
        areion_pq_slhdsa_asura_sign128s(sig_buf, sk64, msg32, 32U, opt16);
        (void)areion_pq_set_tier_code(AREION_PQ_TIER_PUREC);
    }
    AREION_PQ_BENCH_OP("SLH_DSA_ASURA_128s_Verify", AREION_PQ_SLHDSA_ASURA128S_SIG_SIZE, 16U,
                       g_bench_sink ^= (uint8_t)areion_pq_slhdsa_asura_verify128s(pk32, msg32, 32U, sig_buf));

    areion_pq_slhdsa_asura_keygen256f(pk64, sk128, seed96);
    AREION_PQ_BENCH_OP("SLH_DSA_ASURA_256f_Sign", AREION_PQ_SLHDSA_ASURA256F_SIG_SIZE, 2U,
                       areion_pq_slhdsa_asura_sign256f(sig_buf, sk128, msg32, 32U, opt32));
    AREION_PQ_BENCH_OP("SLH_DSA_ASURA_256f_Verify", AREION_PQ_SLHDSA_ASURA256F_SIG_SIZE, 8U,
                       g_bench_sink ^= (uint8_t)areion_pq_slhdsa_asura_verify256f(pk64, msg32, 32U, sig_buf));

    if (strcmp(areion_pq_tier(), "purec") != 0) {
        areion_pq_slhdsa_asura_keygen256s(pk64, sk128, seed96);
        AREION_PQ_BENCH_OP("SLH_DSA_ASURA_256s_Sign", AREION_PQ_SLHDSA_ASURA256S_SIG_SIZE, 1U,
                           areion_pq_slhdsa_asura_sign256s(sig_buf, sk128, msg32, 32U, opt32));
    } else {
        areion_pq_tier_t fast_t = bench_fastest_supported_tier();
        (void)areion_pq_set_tier_code(fast_t);
        areion_pq_slhdsa_asura_keygen256s(pk64, sk128, seed96);
        areion_pq_slhdsa_asura_sign256s(sig_buf, sk128, msg32, 32U, opt32);
        (void)areion_pq_set_tier_code(AREION_PQ_TIER_PUREC);
    }
    AREION_PQ_BENCH_OP("SLH_DSA_ASURA_256s_Verify", AREION_PQ_SLHDSA_ASURA256S_SIG_SIZE, 8U,
                       g_bench_sink ^= (uint8_t)areion_pq_slhdsa_asura_verify256s(pk64, msg32, 32U, sig_buf));

    AREION_PQ_BENCH_OP("AreionKDF_1KB", 1024U, 2048U,
                       areion_pq_kdf_expand(kdf_out, 1024U, m32, 32U, k1, 32U));
    AREION_PQ_BENCH_OP("TEM2_SIV_Encrypt_4KB", 4096U, 1024U,
                       areion_pq_tem2_siv_encrypt(siv_ct, siv_tag, siv_key, siv_nonce, siv_ad, 64U, siv_pt, 4096U));
    AREION_PQ_BENCH_OP("TEM2_SIV_Decrypt_4KB", 4096U, 1024U,
                       g_bench_sink ^= (uint8_t)areion_pq_tem2_siv_decrypt(
                           siv_pt, siv_key, siv_nonce, siv_ad, 64U, siv_ct, 4096U, siv_tag));
    AREION_PQ_BENCH_OP("ASURA_SIV_Encrypt_4KB", 4096U, 1024U,
                       areion_pq_asura_siv_encrypt(siv_ct, siv_tag, siv_key, siv_nonce, siv_ad, 64U, siv_pt, 4096U));
    AREION_PQ_BENCH_OP("ASURA_SIV_Decrypt_4KB", 4096U, 1024U,
                       g_bench_sink ^= (uint8_t)areion_pq_asura_siv_decrypt(
                           siv_pt, siv_key, siv_nonce, siv_ad, 64U, siv_ct, 4096U, siv_tag));
    AREION_PQ_BENCH_OP("HPKE_ASURA_SealDet_4KB", 4096U, 1024U,
                       areion_pq_hpke_asura_seal_det(siv_ct, siv_tag, k1, m32, 32U, 1ULL, siv_ad, 64U, siv_pt, 4096U));
    AREION_PQ_BENCH_OP("HPKE_ASURA_OpenDet_4KB", 4096U, 1024U,
                       g_bench_sink ^= (uint8_t)areion_pq_hpke_asura_open_det(
                           siv_pt, k1, m32, 32U, 1ULL, siv_ad, 64U, siv_ct, 4096U, siv_tag));

    g_bench_sink = (uint8_t)((uint32_t)g_bench_sink ^ (uint32_t)kdf_out[0] ^
                             (uint32_t)out4_16[0][0] ^ (uint32_t)out4_32[0][0]);
}

int main(int argc, char **argv) {
    static const areion_pq_tier_t all_tiers[] = {
        AREION_PQ_TIER_PUREC,
        AREION_PQ_TIER_AESNI,
        AREION_PQ_TIER_VEX,
        AREION_PQ_TIER_VAESAVX2,
        AREION_PQ_TIER_AVX512,
        AREION_PQ_TIER_ARM64
    };
    const char *avail[8];
    size_t num_avail, t;
    int i;

    (void)setvbuf(stdout, NULL, _IONBF, 0);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--full") == 0) {
            g_full_mode = 1;
        }
    }

    if (argc >= 2 && strcmp(argv[1], "--dump-kat") == 0) {
        const char *tier_arg = (argc >= 3 && strncmp(argv[2], "--", 2) != 0) ? argv[2] : NULL;
        return dump_kat_for_tier(tier_arg, 1);
    }
    if (argc >= 2 && strcmp(argv[1], "--bench") == 0) {
        if (argc >= 3) {
            const char *tname = argv[2];
            if (strncmp(tname, "--tier=", 7) == 0) {
                tname += 7;
            }
            if (strncmp(tname, "--", 2) != 0) {
                if (areion_pq_set_tier(tname) != 0) {
                    return 2;
                }
            }
        }
        run_benchmarks();
        return 0;
    }
    if (argc >= 2 && strncmp(argv[1], "--tier=", 7) == 0) {
        if (areion_pq_set_tier(argv[1] + 7) != 0) {
            return 2;
        }
        run_benchmarks();
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--dudect") == 0) {
        test_dudect_timing(1);
        return 0;
    }

    /* Verify tier name overrides and introspection */
    num_avail = areion_pq_available_tiers(avail, 8U);
    check_true("areion_pq_available_tiers >= 1", num_avail >= 1U);
    for (i = 0; i <= 6; i++) {
        areion_pq_tier_t tc = (areion_pq_tier_t)i;
        int rc = areion_pq_set_tier_code(tc);
        if (areion_pq_tier_supported(tc)) {
            check_true("areion_pq_set_tier_code supported", rc == 0);
        } else {
            check_true("areion_pq_set_tier_code unsupported", rc == -1);
        }
    }
    check_true("areion_pq_set_tier_code(-1)", areion_pq_set_tier_code((areion_pq_tier_t)-1) == -1);
    check_true("areion_pq_set_tier_code(99)", areion_pq_set_tier_code((areion_pq_tier_t)99) == -1);
    check_true("areion_pq_set_tier(purec)", areion_pq_set_tier("purec") == 0 && strcmp(areion_pq_tier(), "purec") == 0);
    check_true("areion_pq_set_tier(purego)", areion_pq_set_tier("purego") == 0 && strcmp(areion_pq_tier(), "purec") == 0);
    check_true("areion_pq_set_tier(SCALAR)", areion_pq_set_tier("  SCALAR ") == 0 && strcmp(areion_pq_tier(), "purec") == 0);
    check_true("areion_pq_set_tier(arm64)",
               areion_pq_set_tier("arm64") == (areion_pq_tier_supported(AREION_PQ_TIER_ARM64) ? 0 : -1));
    check_true("areion_pq_set_tier(invalid)", areion_pq_set_tier("nonexistent_tier") == -1);
    check_true("areion_pq_set_tier(whitespace)", areion_pq_set_tier("   \t\r\n ") == -1);
    check_true("areion_pq_set_tier(trailing)", areion_pq_set_tier("purec extra") == -1);
    check_true("areion_pq_set_tier(too_long)", areion_pq_set_tier("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == -1);
    check_true("areion_pq_set_tier(NULL)", areion_pq_set_tier(NULL) == -1);
#if !defined(_WIN32)
    (void)setenv("AREION_PQ_FORCE_TIER", "purec", 1);
    check_true("env AREION_PQ_FORCE_TIER=purec",
               areion_pq_set_tier("auto") == 0 && areion_pq_tier_code() == AREION_PQ_TIER_PUREC);
    if (areion_pq_tier_supported(AREION_PQ_TIER_AESNI)) {
        (void)setenv("AREION_PQ_FORCE_TIER", "aesni", 1);
        check_true("env AREION_PQ_FORCE_TIER=aesni",
                   areion_pq_set_tier_code(AREION_PQ_TIER_AUTO) == 0 && areion_pq_tier_code() == AREION_PQ_TIER_AESNI);
    }
    (void)setenv("AREION_PQ_FORCE_TIER", "invalid", 1);
    check_true("env AREION_PQ_FORCE_TIER=invalid", areion_pq_set_tier("auto") == 0);
    (void)unsetenv("AREION_PQ_FORCE_TIER");

    (void)setenv("AREION_FORCE_TIER", "purec", 1);
    check_true("env AREION_FORCE_TIER=purec",
               areion_pq_set_tier("auto") == 0 && areion_pq_tier_code() == AREION_PQ_TIER_PUREC);
    (void)unsetenv("AREION_FORCE_TIER");

    (void)setenv("AREION_TIER", "purec", 1);
    check_true("env AREION_TIER=purec",
               areion_pq_set_tier("auto") == 0 && areion_pq_tier_code() == AREION_PQ_TIER_PUREC);
    (void)unsetenv("AREION_TIER");
#endif
    areion_pq_use_hardware_acceleration(false);
    check_true("areion_pq_use_hardware_acceleration(false)", areion_pq_tier_code() == AREION_PQ_TIER_PUREC);
    areion_pq_use_hardware_acceleration(true);
    (void)areion_pq_set_tier("auto");

    printf("Active hardware tier: %s\n", areion_pq_tier());

#if AREION_PQ_HAS_PTHREAD_TEST
    test_multithreaded_dispatch();
#endif

    {
        areion_pq_tier_t hw_tier = areion_pq_tier_code();
        for (t = 0U; t < sizeof(all_tiers) / sizeof(all_tiers[0]); t++) {
            areion_pq_tier_t tier = all_tiers[t];
            int run_slow = (g_full_mode != 0 || tier == hw_tier) ? 1 : 0;
            if (!areion_pq_tier_supported(tier)) {
                continue;
            }
            (void)areion_pq_set_tier_code(tier);
            printf("Testing tier: %s ... ", areion_pq_tier());
            (void)fflush(stdout);
            check_true("areion_pq_selftest", areion_pq_selftest() == 0);
            test_finite_fields_and_witnesses();
            test_gf256_field_irreducibility();
            test_slh_tweakable_hashes();
            test_kdf_siv_and_hpke();
            test_cryptographic_invariants();
            test_signatures_and_wrappers(run_slow);
            test_faest_corrupted_sk_cpub_immunity(run_slow);
            if (run_slow) {
                test_faest_cross_profile_domain_separation();
            }
            test_win64_callee_saved_abi();
            test_unaligned_and_overlap();
            test_timecop_constant_time();
            test_dudect_timing(0);
            printf("OK\n");
        }
    }

    test_all_tiers_pairwise_matrix();

    (void)areion_pq_set_tier_code(AREION_PQ_TIER_AUTO);
    if (g_failures != 0) {
        (void)fprintf(stderr, "FAILED: %d check(s) failed.\n", g_failures);
        return 1;
    }
    printf("ALL TESTS PASSED.\n");
    return 0;
}
