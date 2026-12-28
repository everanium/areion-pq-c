/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 */

#include "areion_pq_internal.h"

#undef areion_soem256x4
#undef areion_asura_encrypt
#undef areion_asura_decrypt
#undef areion_soem256x4
#undef areion_asura_encryptx4
#undef areion_asura_decryptx4
#undef areion_soem256x4
#undef areion_asura_encryptx4_otf
#undef areion_asura_decryptx4_otf
#undef areion_soem256x4
#undef areion_asura_encrypt_rk
#undef areion_asura_decrypt_rk
#undef areion_soem256x4
#undef areion_asura_encryptx4_rk
#undef areion_asura_decryptx4_rk
#undef areion_pq_slh_prf256x4
#undef areion_pq_slh_f_asura128x4
#undef areion_pq_slh_f_asura256x4

/* =========================================================================
 * 1. Small Helpers, Key Padding & 64-Bit Bitsliced ASURA Building Blocks
 * ========================================================================= */

static inline void asura_xor16(uint8_t dst[16], const uint8_t a[16], const uint8_t b[16]) {
    uint64_t w0 = areion_pq_load_le64(&a[0]) ^ areion_pq_load_le64(&b[0]);
    uint64_t w1 = areion_pq_load_le64(&a[8]) ^ areion_pq_load_le64(&b[8]);
    areion_pq_store_le64(&dst[0], w0);
    areion_pq_store_le64(&dst[8], w1);
}

static inline void asura_xor16_masked(uint8_t dst[16], const uint8_t src[16], uint64_t mask64) {
    uint64_t w0 = areion_pq_load_le64(&dst[0]) ^ (areion_pq_load_le64(&src[0]) & mask64);
    uint64_t w1 = areion_pq_load_le64(&dst[8]) ^ (areion_pq_load_le64(&src[8]) & mask64);
    areion_pq_store_le64(&dst[0], w0);
    areion_pq_store_le64(&dst[8], w1);
}

static inline void asura_xor32(uint8_t dst[32], const uint8_t a[32], const uint8_t b[32]) {
    uint64_t w0 = areion_pq_load_le64(&a[0]) ^ areion_pq_load_le64(&b[0]);
    uint64_t w1 = areion_pq_load_le64(&a[8]) ^ areion_pq_load_le64(&b[8]);
    uint64_t w2 = areion_pq_load_le64(&a[16]) ^ areion_pq_load_le64(&b[16]);
    uint64_t w3 = areion_pq_load_le64(&a[24]) ^ areion_pq_load_le64(&b[24]);
    areion_pq_store_le64(&dst[0], w0);
    areion_pq_store_le64(&dst[8], w1);
    areion_pq_store_le64(&dst[16], w2);
    areion_pq_store_le64(&dst[24], w3);
}

/* rot5 128->256 key expansion: k32[0..15] = k16[0..15], k32[16+j] = k16[(j+5)&15]. */
static inline void asura_pad_key128(uint8_t k32[32], const uint8_t k16[16]) {
    size_t j;
    memcpy(&k32[0], k16, 16U);
    for (j = 0U; j < 16U; j++) {
        k32[16U + j] = k16[(j + 5U) & 15U];
    }
}

static inline uint8_t asura_gf_mul2_byte(uint8_t b) {
    uint8_t mask = (uint8_t)(0U - (uint8_t)(b >> 7U));
    return (uint8_t)((uint8_t)(b << 1U) ^ (uint8_t)(mask & 0x1BU));
}

static inline void asura_kappa_soft(uint8_t k[32]) {
    const uint8_t *idx0 = asuraConsts[8];
    const uint8_t *idx1 = asuraConsts[9];
    uint8_t tmp[32];
    size_t i;
    for (i = 0U; i < 16U; i++) {
        tmp[i] = asura_gf_mul2_byte(k[idx0[i]]);
        tmp[16U + i] = asura_gf_mul2_byte(k[idx1[i]]);
    }
    memcpy(k, tmp, 32U);
    areion_pq_secure_wipe(tmp, sizeof(tmp));
}

static inline void asura_perm256_split(
    uint8_t x0[16], uint8_t x1[16], const uint8_t p0[16], const uint8_t p1[16]) {
    size_t i;
    for (i = 0U; i < 8U; i++) {
        x0[i] = p0[2U * i];
        x0[8U + i] = p1[2U * i];
        x1[i] = p0[2U * i + 1U];
        x1[8U + i] = p1[2U * i + 1U];
    }
}

static inline void asura_inv_perm256_split(
    uint8_t p0[16], uint8_t p1[16], const uint8_t x0[16], const uint8_t x1[16]) {
    size_t i;
    for (i = 0U; i < 8U; i++) {
        p0[2U * i] = x0[i];
        p0[2U * i + 1U] = x1[i];
        p1[2U * i] = x0[8U + i];
        p1[2U * i + 1U] = x1[8U + i];
    }
}

#define ASURA_BS_BYTE0_MASK 0x0101010101010101ULL

static inline uint16_t asura_bs_rotl16_4(uint16_t x) {
    return (uint16_t)(((uint32_t)x << 4U) | ((uint32_t)x >> 12U));
}

static inline uint16_t asura_bs_rotr16_4(uint16_t x) {
    return (uint16_t)(((uint32_t)x >> 4U) | ((uint32_t)x << 12U));
}

static inline uint16_t asura_bs_rot16_8(uint16_t x) {
    return (uint16_t)(((uint32_t)x << 8U) | ((uint32_t)x >> 8U));
}

static inline uint64_t asura_bs_prep_word(uint64_t u) {
    uint64_t t = ((u >> 24U) ^ u) & 0x00000000ff00ff00ULL;
    u ^= t ^ (t << 24U);
    t = ((u >> 16U) ^ u) & 0x00000000ffff0000ULL;
    u ^= t ^ (t << 16U);
    return u;
}

static inline uint64_t asura_bs_unprep_word(uint64_t u) {
    uint64_t t = ((u >> 16U) ^ u) & 0x00000000ffff0000ULL;
    u ^= t ^ (t << 16U);
    t = ((u >> 24U) ^ u) & 0x00000000ff00ff00ULL;
    u ^= t ^ (t << 24U);
    return u;
}

static inline void asura_bs_prep_block(uint64_t lo, uint64_t hi, uint64_t *u0, uint64_t *u1) {
    uint64_t a0 = (lo & 0x00000000ffffffffULL) | (hi << 32U);
    uint64_t a1 = (lo >> 32U) | (hi & 0xffffffff00000000ULL);
    *u0 = asura_bs_prep_word(a0);
    *u1 = asura_bs_prep_word(a1);
}

static inline void asura_bs_unprep_block(uint64_t u0, uint64_t u1, uint64_t *lo, uint64_t *hi) {
    u0 = asura_bs_unprep_word(u0);
    u1 = asura_bs_unprep_word(u1);
    *lo = (u0 & 0x00000000ffffffffULL) | (u1 << 32U);
    *hi = (u0 >> 32U) | (u1 & 0xffffffff00000000ULL);
}

static inline void asura_bs_pack1(uint64_t q[8], const uint8_t b0[16]) {
    uint64_t lo = areion_pq_load_le64(&b0[0]);
    uint64_t hi = areion_pq_load_le64(&b0[8]);
    uint64_t u0, u1;
    unsigned int k;
    asura_bs_prep_block(lo, hi, &u0, &u1);
    for (k = 0U; k < 8U; k++) {
        q[k] = ((u0 >> k) & ASURA_BS_BYTE0_MASK) | (((u1 >> k) & ASURA_BS_BYTE0_MASK) << 4U);
    }
}

static inline void asura_bs_unpack1(const uint64_t q[8], uint8_t b0[16]) {
    uint64_t u0 = 0ULL;
    uint64_t u1 = 0ULL;
    uint64_t lo, hi;
    unsigned int k;
    for (k = 0U; k < 8U; k++) {
        u0 |= (q[k] & ASURA_BS_BYTE0_MASK) << k;
        u1 |= ((q[k] >> 4U) & ASURA_BS_BYTE0_MASK) << k;
    }
    asura_bs_unprep_block(u0, u1, &lo, &hi);
    areion_pq_store_le64(&b0[0], lo);
    areion_pq_store_le64(&b0[8], hi);
}

static inline void asura_bs_pack2(uint64_t q[8], const uint8_t b0[16], const uint8_t b1[16]) {
    uint64_t u00, u10, u01, u11;
    unsigned int k;
    asura_bs_prep_block(areion_pq_load_le64(&b0[0]), areion_pq_load_le64(&b0[8]), &u00, &u10);
    asura_bs_prep_block(areion_pq_load_le64(&b1[0]), areion_pq_load_le64(&b1[8]), &u01, &u11);
    for (k = 0U; k < 8U; k++) {
        uint64_t c0 = ((u00 >> k) & ASURA_BS_BYTE0_MASK) | (((u01 >> k) & ASURA_BS_BYTE0_MASK) << 1U);
        uint64_t c1 = ((u10 >> k) & ASURA_BS_BYTE0_MASK) | (((u11 >> k) & ASURA_BS_BYTE0_MASK) << 1U);
        q[k] = c0 | (c1 << 4U);
    }
}

static inline void asura_bs_unpack2(const uint64_t q[8], uint8_t b0[16], uint8_t b1[16]) {
    uint64_t u00 = 0ULL, u10 = 0ULL, u01 = 0ULL, u11 = 0ULL;
    uint64_t lo0, hi0, lo1, hi1;
    unsigned int k;
    for (k = 0U; k < 8U; k++) {
        uint64_t xk = q[k];
        u00 |= (xk & ASURA_BS_BYTE0_MASK) << k;
        u01 |= ((xk >> 1U) & ASURA_BS_BYTE0_MASK) << k;
        u10 |= ((xk >> 4U) & ASURA_BS_BYTE0_MASK) << k;
        u11 |= ((xk >> 5U) & ASURA_BS_BYTE0_MASK) << k;
    }
    asura_bs_unprep_block(u00, u10, &lo0, &hi0);
    asura_bs_unprep_block(u01, u11, &lo1, &hi1);
    areion_pq_store_le64(&b0[0], lo0);
    areion_pq_store_le64(&b0[8], hi0);
    areion_pq_store_le64(&b1[0], lo1);
    areion_pq_store_le64(&b1[8], hi1);
}

static inline void asura_bs_shift_rows(uint64_t q[8]) {
    size_t k;
    for (k = 0U; k < 8U; k++) {
        uint64_t x = q[k];
        q[k] = (uint64_t)(uint16_t)x |
               ((uint64_t)asura_bs_rotr16_4((uint16_t)(x >> 16U)) << 16U) |
               ((uint64_t)asura_bs_rot16_8((uint16_t)(x >> 32U)) << 32U) |
               ((uint64_t)asura_bs_rotl16_4((uint16_t)(x >> 48U)) << 48U);
    }
}

static inline void asura_bs_inv_shift_rows(uint64_t q[8]) {
    size_t k;
    for (k = 0U; k < 8U; k++) {
        uint64_t x = q[k];
        q[k] = (uint64_t)(uint16_t)x |
               ((uint64_t)asura_bs_rotl16_4((uint16_t)(x >> 16U)) << 16U) |
               ((uint64_t)asura_bs_rot16_8((uint16_t)(x >> 32U)) << 32U) |
               ((uint64_t)asura_bs_rotr16_4((uint16_t)(x >> 48U)) << 48U);
    }
}

static inline void asura_bs_round_no_key(uint64_t q[8]) {
    areion_bs_sub_bytes(q);
    asura_bs_shift_rows(q);
    areion_bs_mix_columns(q);
}

static inline void asura_bs_inv_round_no_key(uint64_t q[8]) {
    asura_bs_inv_shift_rows(q);
    areion_bs_inv_sub_bytes(q);
    areion_bs_inv_mix_columns(q);
}

/* =========================================================================
 * 2. ASURA-256 Witness Extraction & Algebraic Verification
 * ========================================================================= */

static AREION_PQ_NOINLINE void asura_extract_witness256_purec_body(
    uint8_t c[32], uint8_t w[352],
    const uint8_t m[32], const uint8_t key[32], const uint8_t tweak[16]) {
    uint8_t x0[16], x1[16], u0[16], u1[16], wy0[16], wy1[16];
    uint8_t v0[16], v1[16], p0[16], p1[16], k[32], t[16];
    uint64_t q[8];
    size_t r, i;

    memcpy(x0, &m[0], 16U);
    memcpy(x1, &m[16], 16U);
    memcpy(k, key, 32U);
    memcpy(t, tweak, 16U);

    for (r = 0U; r < 6U; r++) {
        /* Even sub-round 2r: y = F_gamma(x ^ RTK[2r]). */
        for (i = 0U; i < 16U; i++) {
            u0[i] = (uint8_t)((uint8_t)(x0[i] ^ t[i]) ^ (uint8_t)(k[i] ^ asuraRoundConstants[2U * r][i]));
            u1[i] = (uint8_t)((uint8_t)(x1[i] ^ t[i]) ^ k[16U + i]);
        }
        asura_bs_pack2(q, u0, u1);
        asura_bs_inv_round_no_key(q);
        asura_bs_unpack2(q, wy0, wy1);
        memcpy(&w[64U * r], wy0, 16U);
        memcpy(&w[64U * r + 16U], wy1, 16U);

        /* Advance tweakey 2r -> 2r+1. */
        asura_bs_pack1(q, t);
        asura_bs_round_no_key(q);
        asura_bs_unpack1(q, t);
        asura_kappa_soft(k);

        /* Odd sub-round 2r+1: pack (v0, t) for F_delta, and evaluate v1 under F_gamma. */
        for (i = 0U; i < 16U; i++) {
            v0[i] = (uint8_t)((uint8_t)(wy0[i] ^ t[i]) ^ (uint8_t)(k[i] ^ asuraRoundConstants[2U * r + 1U][i]));
            v1[i] = (uint8_t)((uint8_t)(wy1[i] ^ t[i]) ^ k[16U + i]);
        }
        asura_bs_pack2(q, v0, t);
        asura_bs_round_no_key(q);
        asura_bs_unpack2(q, p0, t);

        asura_bs_pack1(q, v1);
        asura_bs_inv_round_no_key(q);
        asura_bs_unpack1(q, p1);

        asura_kappa_soft(k);

        if (r < 5U) {
            asura_perm256_split(x0, x1, p0, p1);
            memcpy(&w[64U * r + 32U], x0, 16U);
            memcpy(&w[64U * r + 48U], x1, 16U);
        }
    }

    for (i = 0U; i < 16U; i++) {
        c[i] = (uint8_t)((uint8_t)(p0[i] ^ t[i]) ^ (uint8_t)(k[i] ^ asuraRoundConstants[12][i]));
        c[16U + i] = (uint8_t)((uint8_t)(p1[i] ^ t[i]) ^ k[16U + i]);
    }

    areion_pq_secure_wipe(q, sizeof(q));
    areion_pq_secure_wipe(k, sizeof(k));
    areion_pq_secure_wipe(t, sizeof(t));
    areion_pq_secure_wipe(x0, sizeof(x0));
    areion_pq_secure_wipe(x1, sizeof(x1));
    areion_pq_secure_wipe(u0, sizeof(u0));
    areion_pq_secure_wipe(u1, sizeof(u1));
    areion_pq_secure_wipe(wy0, sizeof(wy0));
    areion_pq_secure_wipe(wy1, sizeof(wy1));
    areion_pq_secure_wipe(v0, sizeof(v0));
    areion_pq_secure_wipe(v1, sizeof(v1));
    areion_pq_secure_wipe(p0, sizeof(p0));
    areion_pq_secure_wipe(p1, sizeof(p1));
}

void areion_pq_extract_witness_asura256_purec(
    uint8_t c[32], uint8_t w[352],
    const uint8_t m[32], const uint8_t key[32], const uint8_t tweak[16]) {
    asura_extract_witness256_purec_body(c, w, m, key, tweak);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

void areion_pq_extract_witness_asura256(
    uint8_t c[32], uint8_t w[352],
    const uint8_t m[32], const uint8_t key[32], const uint8_t tweak[16]) {
    areion_pq_dispatch_extract_witness_asura256(c, w, m, key, tweak);
}

static void asura_soft_sr_mc2(
    uint8_t out0[16], uint8_t out1[16], const uint8_t in0[16], const uint8_t in1[16]) {
    uint64_t q[8];
    asura_bs_pack2(q, in0, in1);
    areion_bs_mix_columns(q);
    asura_bs_shift_rows(q);
    asura_bs_unpack2(q, out0, out1);
    areion_pq_secure_wipe(q, sizeof(q));
}

static void asura_soft_sr_mc1(uint8_t out[16], const uint8_t in[16]) {
    uint64_t q[8];
    asura_bs_pack1(q, in);
    areion_bs_mix_columns(q);
    asura_bs_shift_rows(q);
    asura_bs_unpack1(q, out);
    areion_pq_secure_wipe(q, sizeof(q));
}

static void asura_soft_isr_imc1(uint8_t out[16], const uint8_t in[16]) {
    uint64_t q[8];
    asura_bs_pack1(q, in);
    areion_bs_inv_mix_columns(q);
    asura_bs_inv_shift_rows(q);
    asura_bs_unpack1(q, out);
    areion_pq_secure_wipe(q, sizeof(q));
}

static inline uint32_t asura_check_sbox_pair(const uint8_t x[16], const uint8_t s[16]) {
    uint32_t diff = 0U;
    size_t j;
    for (j = 0U; j < 16U; j++) {
        uint8_t xj = x[j];
        uint8_t sj = s[j];
        uint8_t uj = areion_pq_gf256_sq(xj);
        uint8_t yj = areion_pq_gf256_affine_inv(sj);
        uint8_t wj = areion_pq_gf256_sq(yj);
        diff |= ((uint32_t)areion_pq_gf256_mul(uj, yj) ^ (uint32_t)xj) |
                ((uint32_t)areion_pq_gf256_mul(wj, xj) ^ (uint32_t)yj);
    }
    return diff;
}

static AREION_PQ_NOINLINE int asura_verify_witness256_purec_body(
    const uint8_t m[32], const uint8_t c[32],
    const uint8_t key[32], const uint8_t tweak[16], const uint8_t w[352]) {
    uint8_t x0[16], x1[16], u0[16], u1[16], wy0[16], wy1[16];
    uint8_t v0[16], v1[16], p0[16], p1[16], z0[16], z1[16], s0[16];
    uint8_t k[32], t[16];
    uint64_t q_t[8];
    uint32_t diff = 0U;
    size_t r, i;

    memcpy(x0, &m[0], 16U);
    memcpy(x1, &m[16], 16U);
    memcpy(k, key, 32U);
    memcpy(t, tweak, 16U);
    asura_bs_pack1(q_t, t);

    for (r = 0U; r < 6U; r++) {
        for (i = 0U; i < 16U; i++) {
            u0[i] = (uint8_t)((uint8_t)(x0[i] ^ t[i]) ^ (uint8_t)(k[i] ^ asuraRoundConstants[2U * r][i]));
            u1[i] = (uint8_t)((uint8_t)(x1[i] ^ t[i]) ^ k[16U + i]);
        }
        memcpy(wy0, &w[64U * r], 16U);
        memcpy(wy1, &w[64U * r + 16U], 16U);

        asura_soft_sr_mc2(z0, z1, wy0, wy1);
        diff |= asura_check_sbox_pair(z0, u0);
        diff |= asura_check_sbox_pair(z1, u1);

        asura_bs_round_no_key(q_t);
        asura_bs_unpack1(q_t, t);
        asura_kappa_soft(k);

        for (i = 0U; i < 16U; i++) {
            v0[i] = (uint8_t)((uint8_t)(wy0[i] ^ t[i]) ^ (uint8_t)(k[i] ^ asuraRoundConstants[2U * r + 1U][i]));
            v1[i] = (uint8_t)((uint8_t)(wy1[i] ^ t[i]) ^ k[16U + i]);
        }

        asura_bs_round_no_key(q_t);
        asura_bs_unpack1(q_t, t);
        asura_kappa_soft(k);

        if (r < 5U) {
            memcpy(x0, &w[64U * r + 32U], 16U);
            memcpy(x1, &w[64U * r + 48U], 16U);
            asura_inv_perm256_split(p0, p1, x0, x1);
        } else {
            for (i = 0U; i < 16U; i++) {
                p0[i] = (uint8_t)((uint8_t)(c[i] ^ t[i]) ^ (uint8_t)(k[i] ^ asuraRoundConstants[12][i]));
                p1[i] = (uint8_t)((uint8_t)(c[16U + i] ^ t[i]) ^ k[16U + i]);
            }
        }

        asura_soft_isr_imc1(s0, p0);
        asura_soft_sr_mc1(z1, p1);
        diff |= asura_check_sbox_pair(v0, s0);
        diff |= asura_check_sbox_pair(z1, v1);
    }

    areion_pq_secure_wipe(q_t, sizeof(q_t));
    areion_pq_secure_wipe(k, sizeof(k));
    areion_pq_secure_wipe(t, sizeof(t));
    areion_pq_secure_wipe(x0, sizeof(x0));
    areion_pq_secure_wipe(x1, sizeof(x1));
    areion_pq_secure_wipe(u0, sizeof(u0));
    areion_pq_secure_wipe(u1, sizeof(u1));
    areion_pq_secure_wipe(wy0, sizeof(wy0));
    areion_pq_secure_wipe(wy1, sizeof(wy1));
    areion_pq_secure_wipe(v0, sizeof(v0));
    areion_pq_secure_wipe(v1, sizeof(v1));
    areion_pq_secure_wipe(p0, sizeof(p0));
    areion_pq_secure_wipe(p1, sizeof(p1));
    areion_pq_secure_wipe(z0, sizeof(z0));
    areion_pq_secure_wipe(z1, sizeof(z1));
    areion_pq_secure_wipe(s0, sizeof(s0));
    return (int)(1U & ((diff - 1U) >> 31U));
}

int areion_pq_verify_witness_asura256_purec(
    const uint8_t m[32], const uint8_t c[32],
    const uint8_t key[32], const uint8_t tweak[16], const uint8_t w[352]) {
    int ok = asura_verify_witness256_purec_body(m, c, key, tweak, w);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
    return ok;
}

#if AREION_PQ_HAS_HW_WITNESS
static inline void asura_wipe352(uint8_t w[352]) {
#if defined(__GNUC__) || defined(__clang__)
    memset(&w[0], 0, 128U);
    memset(&w[128], 0, 128U);
    memset(&w[256], 0, 96U);
    __asm__ __volatile__("" : : "r"(w) : "memory");
#else
    areion_pq_secure_wipe(w, 352U);
#endif
}

static AREION_PQ_NOINLINE int asura_verify_witness256_hw_body(
    const uint8_t m[32], const uint8_t c[32],
    const uint8_t key[32], const uint8_t tweak[16], const uint8_t w[352]) {
    uint8_t c_exp[32];
    uint8_t w_exp[352];
    int ok;
    areion_pq_dispatch_extract_witness_asura256(c_exp, w_exp, m, key, tweak);
    ok = (int)((uint32_t)areion_pq_ct_eq(c, c_exp, 32U) &
               (uint32_t)areion_pq_ct_eq(w, w_exp, 352U));
    areion_pq_secure_wipe(c_exp, sizeof(c_exp));
    asura_wipe352(w_exp);
#if !defined(__OPTIMIZE__)
    (void)areion_pq_ct_eq(c_exp, c_exp, sizeof(c_exp));
#endif
    return ok;
}
#endif

int areion_pq_verify_witness_asura256(
    const uint8_t m[32], const uint8_t c[32],
    const uint8_t key[32], const uint8_t tweak[16], const uint8_t w[352]) {
#if AREION_PQ_HAS_HW_WITNESS
    if (areion_pq_has_hw_extract_witness256()) {
        int ok = asura_verify_witness256_hw_body(m, c, key, tweak, w);
        areion_pq_wipe_software_stack();
        areion_pq_clobber_scratch_gprs();
        return ok;
    }
#endif
    return areion_pq_verify_witness_asura256_purec(m, c, key, tweak, w);
}

/* =========================================================================
 * 3. Track 1: FAEST-ASURA (VOLE-in-the-Head Zero-Knowledge Signatures)
 * ========================================================================= */

typedef struct {
    uint32_t lambda;
    uint32_t k_bytes;
    uint32_t l_bytes;
    uint32_t l_ext;
    uint32_t tau;
    uint32_t depths[32];
    const char *root_dom;
    size_t root_dom_len;
} asura_faest_params_t;

static const asura_faest_params_t asura_faest_params_128s = {
    16U, 16U, 368U, 384U, 13U,
    { 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 8U,
      0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U },
    "FAEST-ASURA-128S-ROOT", 21U
};

static const asura_faest_params_t asura_faest_params_128f = {
    16U, 16U, 368U, 384U, 16U,
    { 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U,
      0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U },
    "FAEST-ASURA-128F-ROOT", 21U
};

static const asura_faest_params_t asura_faest_params_256s = {
    32U, 32U, 384U, 416U, 26U,
    { 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U,
      10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U,
      8U, 8U, 0U, 0U, 0U, 0U, 0U, 0U },
    "FAEST-ASURA-256S-ROOT", 21U
};

static const asura_faest_params_t asura_faest_params_256f = {
    32U, 32U, 384U, 416U, 32U,
    { 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U,
      8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U },
    "FAEST-ASURA-256F-ROOT", 21U
};

static void asura_faest_derive_tm(uint8_t tweak16[16], uint8_t m_pub[32], const uint8_t p_seed[32]) {
    static const uint8_t twk0[16] = {
        'F', 'A', 'E', 'S', 'T', '-', 'A', 'S', 'U', 'R', 'A', '-', 'T', 'W', 'K', '0'
    };
    static const uint8_t msg1[16] = {
        'F', 'A', 'E', 'S', 'T', '-', 'A', 'S', 'U', 'R', 'A', '-', 'M', 'S', 'G', '1'
    };
    uint8_t t_full[32];

    areion_asura_encrypt_otf(t_full, p_seed, p_seed, twk0);
    asura_xor32(t_full, t_full, p_seed);
    memcpy(tweak16, t_full, 16U);

    areion_asura_encrypt_otf(m_pub, p_seed, p_seed, msg1);
    asura_xor32(m_pub, m_pub, p_seed);

    areion_pq_secure_wipe(t_full, sizeof(t_full));
}

static void asura_faest_expand_pub_tweak(
    uint8_t pub_tk0[13][16], uint8_t pub_tk1[13][16], const uint8_t tweak16[16]) {
    uint8_t t_cur[16];
    uint64_t q_t[8];
    size_t s;

    memcpy(t_cur, tweak16, 16U);
    asura_xor16(pub_tk0[0], t_cur, asuraRoundConstants[0]);
    memcpy(pub_tk1[0], t_cur, 16U);

    asura_bs_pack1(q_t, t_cur);
    for (s = 1U; s < 13U; s++) {
        asura_bs_round_no_key(q_t);
        asura_bs_unpack1(q_t, t_cur);
        asura_xor16(pub_tk0[s], t_cur, asuraRoundConstants[s]);
        memcpy(pub_tk1[s], t_cur, 16U);
    }
    areion_pq_secure_wipe(t_cur, sizeof(t_cur));
    areion_pq_secure_wipe(q_t, sizeof(q_t));
}

static void asura_qs_kappa_wires(areion_pq_qs_byte_wire_t k_wires[32]) {
    const uint8_t *idx0 = asuraConsts[8];
    const uint8_t *idx1 = asuraConsts[9];
    areion_pq_qs_byte_wire_t next[32];
    size_t j;
    for (j = 0U; j < 16U; j++) {
        areion_pq_qs_xtime_byte_wire(&next[j], &k_wires[idx0[j]]);
        areion_pq_qs_xtime_byte_wire(&next[16U + j], &k_wires[idx1[j]]);
    }
    memcpy(k_wires, next, sizeof(next));
    areion_pq_secure_wipe(next, sizeof(next));
}

static void asura_qs_inv_perm256_wires(
    areion_pq_qs_byte_wire_t p0[16], areion_pq_qs_byte_wire_t p1[16],
    const areion_pq_qs_byte_wire_t x0[16], const areion_pq_qs_byte_wire_t x1[16]) {
    size_t i;
    for (i = 0U; i < 8U; i++) {
        memcpy(&p0[2U * i], &x0[i], sizeof(p0[0]));
        memcpy(&p0[2U * i + 1U], &x1[i], sizeof(p0[0]));
        memcpy(&p1[2U * i], &x0[8U + i], sizeof(p1[0]));
        memcpy(&p1[2U * i + 1U], &x1[8U + i], sizeof(p1[0]));
    }
}

static AREION_PQ_NOINLINE void asura_faest_eval_quicksilver128(
    const asura_faest_params_t *p,
    const uint8_t m_pub[32], const uint8_t tweak16[16], const uint8_t c_pub[32],
    const uint8_t *w_full, const uint8_t bit_tags[][16],
    int is_verifier, const uint8_t delta_lane[16], const uint8_t chi[16],
    uint8_t a1_acc[16], uint8_t a0_or_bv_acc[16]) {
    uint8_t pub_tk0[13][16], pub_tk1[13][16];
    areion_pq_qs_byte_wire_t k_wires[32];
    areion_pq_qs_byte_wire_t x0[16], x1[16], uv0[16], uv1[16], wy0[16], wy1[16];
    areion_pq_qs_byte_wire_t t0[16], t1[16];
    uint32_t j, r;

    memset(a1_acc, 0, 16U);
    memset(a0_or_bv_acc, 0, 16U);
    memset(x0, 0, sizeof(x0));
    memset(x1, 0, sizeof(x1));
    asura_faest_expand_pub_tweak(pub_tk0, pub_tk1, tweak16);

    for (j = 0U; j < 16U; j++) {
        areion_pq_qs_wire_from_witness_byte(&k_wires[j], j, w_full, bit_tags, is_verifier);
    }
    for (j = 0U; j < 16U; j++) {
        memcpy(&k_wires[16U + j], &k_wires[(j + 5U) & 15U], sizeof(k_wires[0]));
    }

    for (r = 0U; r < 6U; r++) {
        uint32_t base_even = p->k_bytes + 64U * r;
        size_t sr_even = 2U * (size_t)r;
        size_t sr_odd = sr_even + 1U;

        /* 1. Even sub-round 2r */
        if (r == 0U) {
            for (j = 0U; j < 16U; j++) {
                areion_pq_qs_add_const_byte(
                    &uv0[j], &k_wires[j], (uint8_t)(m_pub[j] ^ pub_tk0[0][j]), is_verifier, delta_lane);
                areion_pq_qs_add_const_byte(
                    &uv1[j], &k_wires[16U + j], (uint8_t)(m_pub[16U + j] ^ pub_tk1[0][j]), is_verifier, delta_lane);
            }
        } else {
            for (j = 0U; j < 16U; j++) {
                areion_pq_qs_xor_byte_wire(&uv0[j], &x0[j], &k_wires[j]);
                areion_pq_qs_add_const_byte(&uv0[j], &uv0[j], pub_tk0[sr_even][j], is_verifier, delta_lane);
                areion_pq_qs_xor_byte_wire(&uv1[j], &x1[j], &k_wires[16U + j]);
                areion_pq_qs_add_const_byte(&uv1[j], &uv1[j], pub_tk1[sr_even][j], is_verifier, delta_lane);
            }
        }

        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_wire_from_witness_byte(&wy0[j], base_even + j, w_full, bit_tags, is_verifier);
            areion_pq_qs_wire_from_witness_byte(&wy1[j], base_even + 16U + j, w_full, bit_tags, is_verifier);
        }

        areion_pq_qs_mix_columns_block(t0, wy0);
        areion_pq_qs_shift_rows_block(t1, t0);
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_eval_sbox_gate(&t1[j], &uv0[j], is_verifier, delta_lane, chi, a1_acc, a0_or_bv_acc);
        }

        areion_pq_qs_mix_columns_block(t0, wy1);
        areion_pq_qs_shift_rows_block(t1, t0);
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_eval_sbox_gate(&t1[j], &uv1[j], is_verifier, delta_lane, chi, a1_acc, a0_or_bv_acc);
        }

        asura_qs_kappa_wires(k_wires);

        /* 2. Odd sub-round 2r+1 */
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_xor_byte_wire(&uv0[j], &wy0[j], &k_wires[j]);
            areion_pq_qs_add_const_byte(&uv0[j], &uv0[j], pub_tk0[sr_odd][j], is_verifier, delta_lane);
            areion_pq_qs_xor_byte_wire(&uv1[j], &wy1[j], &k_wires[16U + j]);
            areion_pq_qs_add_const_byte(&uv1[j], &uv1[j], pub_tk1[sr_odd][j], is_verifier, delta_lane);
        }

        asura_qs_kappa_wires(k_wires);

        if (r < 5U) {
            uint32_t base_odd = p->k_bytes + 64U * r + 32U;
            for (j = 0U; j < 16U; j++) {
                areion_pq_qs_wire_from_witness_byte(&x0[j], base_odd + j, w_full, bit_tags, is_verifier);
                areion_pq_qs_wire_from_witness_byte(&x1[j], base_odd + 16U + j, w_full, bit_tags, is_verifier);
            }
            asura_qs_inv_perm256_wires(wy0, wy1, x0, x1);
        } else {
            for (j = 0U; j < 16U; j++) {
                areion_pq_qs_add_const_byte(
                    &wy0[j], &k_wires[j], (uint8_t)(c_pub[j] ^ pub_tk0[12][j]), is_verifier, delta_lane);
                areion_pq_qs_add_const_byte(
                    &wy1[j], &k_wires[16U + j], (uint8_t)(c_pub[16U + j] ^ pub_tk1[12][j]), is_verifier, delta_lane);
            }
        }

        areion_pq_qs_inv_mix_columns_block(t0, wy0);
        areion_pq_qs_inv_shift_rows_block(t1, t0);
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_eval_sbox_gate(&uv0[j], &t1[j], is_verifier, delta_lane, chi, a1_acc, a0_or_bv_acc);
        }

        areion_pq_qs_mix_columns_block(t0, wy1);
        areion_pq_qs_shift_rows_block(t1, t0);
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_eval_sbox_gate(&t1[j], &uv1[j], is_verifier, delta_lane, chi, a1_acc, a0_or_bv_acc);
        }
    }

    areion_pq_secure_wipe(k_wires, sizeof(k_wires));
    areion_pq_secure_wipe(x0, sizeof(x0));
    areion_pq_secure_wipe(x1, sizeof(x1));
    areion_pq_secure_wipe(uv0, sizeof(uv0));
    areion_pq_secure_wipe(uv1, sizeof(uv1));
    areion_pq_secure_wipe(wy0, sizeof(wy0));
    areion_pq_secure_wipe(wy1, sizeof(wy1));
    areion_pq_secure_wipe(t0, sizeof(t0));
    areion_pq_secure_wipe(t1, sizeof(t1));
    areion_pq_wipe_software_stack();
}

static AREION_PQ_NOINLINE void asura_faest_eval_quicksilver256(
    const asura_faest_params_t *p,
    const uint8_t m_pub[32], const uint8_t tweak16[16], const uint8_t c_pub[32],
    const uint8_t *w_full,
    const uint8_t bit_tags0[][16], const uint8_t bit_tags1[][16],
    int is_verifier, const uint8_t delta[32], const uint8_t chi[32],
    uint8_t a1_acc[32], uint8_t a0_or_bv_acc[32]) {
    uint8_t pub_tk0[13][16], pub_tk1[13][16];
    areion_pq_qs_byte_wire_t k_wires0[32], k_wires1[32];
    areion_pq_qs_byte_wire_t x0_0[16], x0_1[16], x1_0[16], x1_1[16];
    areion_pq_qs_byte_wire_t uv0_0[16], uv0_1[16], uv1_0[16], uv1_1[16];
    areion_pq_qs_byte_wire_t wy0_0[16], wy0_1[16], wy1_0[16], wy1_1[16];
    areion_pq_qs_byte_wire_t t0_0[16], t0_1[16], t1_0[16], t1_1[16];
    uint32_t j, r;

    memset(a1_acc, 0, 32U);
    memset(a0_or_bv_acc, 0, 32U);
    memset(x0_0, 0, sizeof(x0_0));
    memset(x0_1, 0, sizeof(x0_1));
    memset(x1_0, 0, sizeof(x1_0));
    memset(x1_1, 0, sizeof(x1_1));
    asura_faest_expand_pub_tweak(pub_tk0, pub_tk1, tweak16);

    for (j = 0U; j < 32U; j++) {
        areion_pq_qs_wire_from_witness_byte(&k_wires0[j], j, w_full, bit_tags0, is_verifier);
        areion_pq_qs_wire_from_witness_byte(&k_wires1[j], j, w_full, bit_tags1, is_verifier);
    }

    for (r = 0U; r < 6U; r++) {
        uint32_t base_even = p->k_bytes + 64U * r;
        size_t sr_even = 2U * (size_t)r;
        size_t sr_odd = sr_even + 1U;

        /* 1. Even sub-round 2r */
        if (r == 0U) {
            for (j = 0U; j < 16U; j++) {
                uint8_t c0 = (uint8_t)(m_pub[j] ^ pub_tk0[0][j]);
                uint8_t c1 = (uint8_t)(m_pub[16U + j] ^ pub_tk1[0][j]);
                areion_pq_qs_add_const_byte(&uv0_0[j], &k_wires0[j], c0, is_verifier, &delta[0]);
                areion_pq_qs_add_const_byte(&uv0_1[j], &k_wires1[j], c0, is_verifier, &delta[16]);
                areion_pq_qs_add_const_byte(&uv1_0[j], &k_wires0[16U + j], c1, is_verifier, &delta[0]);
                areion_pq_qs_add_const_byte(&uv1_1[j], &k_wires1[16U + j], c1, is_verifier, &delta[16]);
            }
        } else {
            for (j = 0U; j < 16U; j++) {
                areion_pq_qs_xor_byte_wire(&uv0_0[j], &x0_0[j], &k_wires0[j]);
                areion_pq_qs_add_const_byte(&uv0_0[j], &uv0_0[j], pub_tk0[sr_even][j], is_verifier, &delta[0]);
                areion_pq_qs_xor_byte_wire(&uv0_1[j], &x0_1[j], &k_wires1[j]);
                areion_pq_qs_add_const_byte(&uv0_1[j], &uv0_1[j], pub_tk0[sr_even][j], is_verifier, &delta[16]);

                areion_pq_qs_xor_byte_wire(&uv1_0[j], &x1_0[j], &k_wires0[16U + j]);
                areion_pq_qs_add_const_byte(&uv1_0[j], &uv1_0[j], pub_tk1[sr_even][j], is_verifier, &delta[0]);
                areion_pq_qs_xor_byte_wire(&uv1_1[j], &x1_1[j], &k_wires1[16U + j]);
                areion_pq_qs_add_const_byte(&uv1_1[j], &uv1_1[j], pub_tk1[sr_even][j], is_verifier, &delta[16]);
            }
        }

        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_wire_from_witness_byte(&wy0_0[j], base_even + j, w_full, bit_tags0, is_verifier);
            areion_pq_qs_wire_from_witness_byte(&wy1_0[j], base_even + 16U + j, w_full, bit_tags0, is_verifier);
            areion_pq_qs_wire_from_witness_byte(&wy0_1[j], base_even + j, w_full, bit_tags1, is_verifier);
            areion_pq_qs_wire_from_witness_byte(&wy1_1[j], base_even + 16U + j, w_full, bit_tags1, is_verifier);
        }

        areion_pq_qs_mix_columns_block(t0_0, wy0_0);
        areion_pq_qs_shift_rows_block(t1_0, t0_0);
        areion_pq_qs_mix_columns_block(t0_1, wy0_1);
        areion_pq_qs_shift_rows_block(t1_1, t0_1);
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_eval_sbox_gate256(
                &t1_0[j], &t1_1[j], &uv0_0[j], &uv0_1[j],
                is_verifier, delta, chi, a1_acc, a0_or_bv_acc);
        }

        areion_pq_qs_mix_columns_block(t0_0, wy1_0);
        areion_pq_qs_shift_rows_block(t1_0, t0_0);
        areion_pq_qs_mix_columns_block(t0_1, wy1_1);
        areion_pq_qs_shift_rows_block(t1_1, t0_1);
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_eval_sbox_gate256(
                &t1_0[j], &t1_1[j], &uv1_0[j], &uv1_1[j],
                is_verifier, delta, chi, a1_acc, a0_or_bv_acc);
        }

        asura_qs_kappa_wires(k_wires0);
        asura_qs_kappa_wires(k_wires1);

        /* 2. Odd sub-round 2r+1 */
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_xor_byte_wire(&uv0_0[j], &wy0_0[j], &k_wires0[j]);
            areion_pq_qs_add_const_byte(&uv0_0[j], &uv0_0[j], pub_tk0[sr_odd][j], is_verifier, &delta[0]);
            areion_pq_qs_xor_byte_wire(&uv0_1[j], &wy0_1[j], &k_wires1[j]);
            areion_pq_qs_add_const_byte(&uv0_1[j], &uv0_1[j], pub_tk0[sr_odd][j], is_verifier, &delta[16]);

            areion_pq_qs_xor_byte_wire(&uv1_0[j], &wy1_0[j], &k_wires0[16U + j]);
            areion_pq_qs_add_const_byte(&uv1_0[j], &uv1_0[j], pub_tk1[sr_odd][j], is_verifier, &delta[0]);
            areion_pq_qs_xor_byte_wire(&uv1_1[j], &wy1_1[j], &k_wires1[16U + j]);
            areion_pq_qs_add_const_byte(&uv1_1[j], &uv1_1[j], pub_tk1[sr_odd][j], is_verifier, &delta[16]);
        }

        asura_qs_kappa_wires(k_wires0);
        asura_qs_kappa_wires(k_wires1);

        if (r < 5U) {
            uint32_t base_odd = p->k_bytes + 64U * r + 32U;
            for (j = 0U; j < 16U; j++) {
                areion_pq_qs_wire_from_witness_byte(&x0_0[j], base_odd + j, w_full, bit_tags0, is_verifier);
                areion_pq_qs_wire_from_witness_byte(&x1_0[j], base_odd + 16U + j, w_full, bit_tags0, is_verifier);
                areion_pq_qs_wire_from_witness_byte(&x0_1[j], base_odd + j, w_full, bit_tags1, is_verifier);
                areion_pq_qs_wire_from_witness_byte(&x1_1[j], base_odd + 16U + j, w_full, bit_tags1, is_verifier);
            }
            asura_qs_inv_perm256_wires(wy0_0, wy1_0, x0_0, x1_0);
            asura_qs_inv_perm256_wires(wy0_1, wy1_1, x0_1, x1_1);
        } else {
            for (j = 0U; j < 16U; j++) {
                uint8_t c0 = (uint8_t)(c_pub[j] ^ pub_tk0[12][j]);
                uint8_t c1 = (uint8_t)(c_pub[16U + j] ^ pub_tk1[12][j]);
                areion_pq_qs_add_const_byte(&wy0_0[j], &k_wires0[j], c0, is_verifier, &delta[0]);
                areion_pq_qs_add_const_byte(&wy0_1[j], &k_wires1[j], c0, is_verifier, &delta[16]);
                areion_pq_qs_add_const_byte(&wy1_0[j], &k_wires0[16U + j], c1, is_verifier, &delta[0]);
                areion_pq_qs_add_const_byte(&wy1_1[j], &k_wires1[16U + j], c1, is_verifier, &delta[16]);
            }
        }

        areion_pq_qs_inv_mix_columns_block(t0_0, wy0_0);
        areion_pq_qs_inv_shift_rows_block(t1_0, t0_0);
        areion_pq_qs_inv_mix_columns_block(t0_1, wy0_1);
        areion_pq_qs_inv_shift_rows_block(t1_1, t0_1);
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_eval_sbox_gate256(
                &uv0_0[j], &uv0_1[j], &t1_0[j], &t1_1[j],
                is_verifier, delta, chi, a1_acc, a0_or_bv_acc);
        }

        areion_pq_qs_mix_columns_block(t0_0, wy1_0);
        areion_pq_qs_shift_rows_block(t1_0, t0_0);
        areion_pq_qs_mix_columns_block(t0_1, wy1_1);
        areion_pq_qs_shift_rows_block(t1_1, t0_1);
        for (j = 0U; j < 16U; j++) {
            areion_pq_qs_eval_sbox_gate256(
                &t1_0[j], &t1_1[j], &uv1_0[j], &uv1_1[j],
                is_verifier, delta, chi, a1_acc, a0_or_bv_acc);
        }
    }

    areion_pq_secure_wipe(k_wires0, sizeof(k_wires0));
    areion_pq_secure_wipe(k_wires1, sizeof(k_wires1));
    areion_pq_secure_wipe(x0_0, sizeof(x0_0));
    areion_pq_secure_wipe(x0_1, sizeof(x0_1));
    areion_pq_secure_wipe(x1_0, sizeof(x1_0));
    areion_pq_secure_wipe(x1_1, sizeof(x1_1));
    areion_pq_secure_wipe(uv0_0, sizeof(uv0_0));
    areion_pq_secure_wipe(uv0_1, sizeof(uv0_1));
    areion_pq_secure_wipe(uv1_0, sizeof(uv1_0));
    areion_pq_secure_wipe(uv1_1, sizeof(uv1_1));
    areion_pq_secure_wipe(wy0_0, sizeof(wy0_0));
    areion_pq_secure_wipe(wy0_1, sizeof(wy0_1));
    areion_pq_secure_wipe(wy1_0, sizeof(wy1_0));
    areion_pq_secure_wipe(wy1_1, sizeof(wy1_1));
    areion_pq_secure_wipe(t0_0, sizeof(t0_0));
    areion_pq_secure_wipe(t0_1, sizeof(t0_1));
    areion_pq_secure_wipe(t1_0, sizeof(t1_0));
    areion_pq_secure_wipe(t1_1, sizeof(t1_1));
    areion_pq_wipe_software_stack();
}

static AREION_PQ_NOINLINE void asura_faest_keygen128_core_body(
    uint8_t pk[48], uint8_t sk[64], const uint8_t seed[32]) {
    uint8_t k32[32], p_seed[32], tweak16[16], m_pub[32], c[32];

    asura_pad_key128(k32, &seed[0]);
    memcpy(&p_seed[0], &seed[16], 16U);
    memcpy(&p_seed[16], &seed[16], 16U);
    asura_faest_derive_tm(tweak16, m_pub, p_seed);
    areion_asura_encrypt_otf(c, m_pub, k32, tweak16);

    memcpy(&pk[0], &seed[16], 16U);
    memcpy(&pk[16], c, 32U);

    memcpy(&sk[0], &seed[0], 16U);
    memcpy(&sk[16], &seed[16], 16U);
    memcpy(&sk[32], c, 32U);

    areion_pq_secure_wipe(k32, sizeof(k32));
    areion_pq_secure_wipe(p_seed, sizeof(p_seed));
    areion_pq_secure_wipe(tweak16, sizeof(tweak16));
    areion_pq_secure_wipe(m_pub, sizeof(m_pub));
    areion_pq_secure_wipe(c, sizeof(c));
}

static void asura_faest_keygen128_core(uint8_t pk[48], uint8_t sk[64], const uint8_t seed[32]) {
    asura_faest_keygen128_core_body(pk, sk, seed);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE void asura_faest_keygen256_core_body(
    uint8_t pk[64], uint8_t sk[96], const uint8_t seed[64]) {
    uint8_t k32[32], p_seed[32], tweak16[16], m_pub[32], c[32];

    memcpy(k32, &seed[0], 32U);
    memcpy(p_seed, &seed[32], 32U);
    asura_faest_derive_tm(tweak16, m_pub, p_seed);
    areion_asura_encrypt_otf(c, m_pub, k32, tweak16);

    memcpy(&pk[0], p_seed, 32U);
    memcpy(&pk[32], c, 32U);

    memcpy(&sk[0], k32, 32U);
    memcpy(&sk[32], p_seed, 32U);
    memcpy(&sk[64], c, 32U);

    areion_pq_secure_wipe(k32, sizeof(k32));
    areion_pq_secure_wipe(p_seed, sizeof(p_seed));
    areion_pq_secure_wipe(tweak16, sizeof(tweak16));
    areion_pq_secure_wipe(m_pub, sizeof(m_pub));
    areion_pq_secure_wipe(c, sizeof(c));
}

static void asura_faest_keygen256_core(uint8_t pk[64], uint8_t sk[96], const uint8_t seed[64]) {
    asura_faest_keygen256_core_body(pk, sk, seed);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE void asura_faest_sign_core_impl(
    const asura_faest_params_t *p, uint8_t *sig_out,
    const uint8_t *sk,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *opt_rand,
    uint8_t *arena) {
    uint8_t k32[32], p_seed[32], c_pub[32], pk_bytes[64], tweak16[16], m_pub[32];
    uint8_t w_full[384];
    uint8_t opt_local[32];
    uint8_t root_buf[32 + 32 * 32], salt[32];
    uint8_t u0[416], h_trees[32][32];
    uint8_t row_j[416], ut[416], d_ext[416], chi[32];
    uint8_t zero_delta[32], qs_u[32], w_poly[32], delta_in[96], delta[32];
    uint8_t path_node[32], c0[32], c1[32];
    areion_pq_iov_t seed_iov[4], fs_iov[6];
    size_t nodes_bytes = (size_t)1024U * (size_t)p->lambda;
    uint8_t *cur_nodes = &arena[0];
    uint8_t *q_rows_base = &arena[nodes_bytes];
    size_t sk_prefix_len = 2U * (size_t)p->k_bytes;
    size_t pk_len, off, com_off;
    uint32_t bit_off, t, lvl, rev, j, b, i;

    if (p->k_bytes == 16U) {
        asura_pad_key128(k32, &sk[0]);
        memcpy(&p_seed[0], &sk[16], 16U);
        memcpy(&p_seed[16], &sk[16], 16U);
    } else {
        memcpy(k32, &sk[0], 32U);
        memcpy(p_seed, &sk[32], 32U);
    }

    /* FAEST-12 canonical c_pub re-derivation: never read sk[2*k_bytes..]. */
    asura_faest_derive_tm(tweak16, m_pub, p_seed);
    memset(w_full, 0, sizeof(w_full));
    memcpy(&w_full[0], &sk[0], (size_t)p->k_bytes);
    areion_pq_dispatch_extract_witness_asura256(c_pub, &w_full[p->k_bytes], m_pub, k32, tweak16);

    pk_len = (size_t)p->k_bytes + 32U;
    memcpy(&pk_bytes[0], &sk[p->k_bytes], (size_t)p->k_bytes);
    memcpy(&pk_bytes[p->k_bytes], c_pub, 32U);

    memset(opt_local, 0, sizeof(opt_local));
    if (opt_rand != NULL) {
        memcpy(opt_local, opt_rand, (size_t)p->lambda);
    }
    seed_iov[0].ptr = sk;
    seed_iov[0].len = sk_prefix_len;
    seed_iov[1].ptr = c_pub;
    seed_iov[1].len = 32U;
    seed_iov[2].ptr = opt_local;
    seed_iov[2].len = (size_t)p->lambda;
    seed_iov[3].ptr = msg;
    seed_iov[3].len = msg_len;
    areion_pq_kdf_expand_iov(
        seed_iov, 4U,
        (const uint8_t *)p->root_dom, p->root_dom_len,
        root_buf, 32U + (size_t)p->tau * (size_t)p->lambda);

    memcpy(salt, &root_buf[0], 32U);
    memcpy(&sig_out[0], salt, 32U);

    memset(u0, 0, sizeof(u0));
    memset(q_rows_base, 0, (size_t)(8U * p->lambda) * (size_t)p->l_ext);
    memset(h_trees, 0, sizeof(h_trees));

    bit_off = 0U;
    for (t = 0U; t < p->tau; t++) {
        uint32_t dt = p->depths[t];
        uint32_t nt = 1U << dt;

        memcpy(cur_nodes, &root_buf[32U + t * p->lambda], (size_t)p->lambda);
        for (lvl = 0U; lvl < dt; lvl++) {
            uint32_t num_nodes = 1U << lvl;
            for (rev = num_nodes; rev > 0U; rev--) {
                uint32_t idx = rev - 1U;
                areion_pq_faest_expand_node(
                    p->lambda, salt, t, lvl, idx,
                    &cur_nodes[(size_t)idx * (size_t)p->lambda],
                    c0, c1);
                memcpy(&cur_nodes[(size_t)(2U * idx) * (size_t)p->lambda], c0, (size_t)p->lambda);
                memcpy(&cur_nodes[(size_t)(2U * idx + 1U) * (size_t)p->lambda], c1, (size_t)p->lambda);
            }
        }

        memset(ut, 0, sizeof(ut));
        for (j = 0U; j < nt; j++) {
            uint8_t *com_slot = (t < p->tau - 1U) ? &cur_nodes[(size_t)j * (size_t)p->lambda] : NULL;
            areion_pq_faest_expand_leaf(
                p->lambda, p->l_ext, salt, t, j,
                &cur_nodes[(size_t)j * (size_t)p->lambda],
                row_j, com_slot);
            areion_pq_dispatch_vole_xor_row_nowipe(ut, row_j, (size_t)p->l_ext);
            for (b = 0U; b < dt; b++) {
                if (((j >> b) & 1U) != 0U) {
                    uint8_t *q_row = &q_rows_base[(size_t)(bit_off + b) * (size_t)p->l_ext];
                    areion_pq_dispatch_vole_xor_row_nowipe(q_row, row_j, (size_t)p->l_ext);
                }
            }
        }

        if (t < p->tau - 1U) {
            areion_pq_kdf_expand_body(
                h_trees[t], 32U,
                cur_nodes, (size_t)nt * (size_t)p->lambda,
                salt, 32U);
        }
        if (t == 0U) {
            memcpy(u0, ut, (size_t)p->l_ext);
        } else {
            uint8_t *ct_dst = &sig_out[32U + (size_t)t * (size_t)p->l_ext];
            for (i = 0U; i < p->l_ext; i++) {
                ct_dst[i] = (uint8_t)(u0[i] ^ ut[i]);
            }
        }
        bit_off += dt;
    }

    memset(d_ext, 0, sizeof(d_ext));
    for (i = 0U; i < p->l_bytes; i++) {
        d_ext[i] = (uint8_t)(w_full[i] ^ u0[i]);
    }

    off = 32U + (size_t)p->tau * (size_t)p->l_ext;

    fs_iov[0].ptr = pk_bytes;
    fs_iov[0].len = pk_len;
    fs_iov[1].ptr = msg;
    fs_iov[1].len = msg_len;
    fs_iov[2].ptr = salt;
    fs_iov[2].len = 32U;
    fs_iov[3].ptr = &h_trees[0][0];
    fs_iov[3].len = (size_t)(p->tau - 1U) * 32U;
    fs_iov[4].ptr = d_ext;
    fs_iov[4].len = (size_t)p->l_bytes;
    fs_iov[5].ptr = &sig_out[32U + (size_t)p->l_ext];
    fs_iov[5].len = (size_t)(p->tau - 1U) * (size_t)p->l_ext;
    areion_pq_kdf_expand_iov(
        fs_iov, 6U,
        (const uint8_t *)"FAEST-ASURA-FS-CHI", 18U,
        chi, (size_t)p->lambda);
    chi[0] |= 0x01U;

    memset(zero_delta, 0, sizeof(zero_delta));
    memset(qs_u, 0, sizeof(qs_u));
    memset(w_poly, 0, sizeof(w_poly));

    if (p->lambda == 16U) {
        uint8_t a1_acc[16], a0_acc[16], q_mask[16];
        const uint8_t (*bit_tags0)[16];
        areion_pq_faest_transpose_arena128(arena, p->l_ext);
        bit_tags0 = (const uint8_t (*)[16])(void *)&arena[0];
        asura_faest_eval_quicksilver128(
            p, m_pub, tweak16, c_pub, w_full,
            bit_tags0, 0, zero_delta, chi, a1_acc, a0_acc);
        areion_pq_faest_fold_mask128(q_mask, bit_tags0, 8U * p->l_bytes);
        for (i = 0U; i < 16U; i++) {
            uint8_t u_mask_byte = u0[p->l_bytes + i];
            qs_u[i] = (uint8_t)(a1_acc[i] ^ u_mask_byte);
            d_ext[p->l_bytes + i] = qs_u[i];
            w_poly[i] = (uint8_t)(a0_acc[i] ^ q_mask[i]);
        }
        areion_pq_secure_wipe(a1_acc, sizeof(a1_acc));
        areion_pq_secure_wipe(a0_acc, sizeof(a0_acc));
        areion_pq_secure_wipe(q_mask, sizeof(q_mask));
    } else {
        uint8_t a1_acc[32], a0_acc[32], q_mask[32];
        size_t lane_bytes = (size_t)128U * (size_t)p->l_ext;
        const uint8_t (*bit_tags0)[16];
        const uint8_t (*bit_tags1)[16];
        areion_pq_faest_transpose_arena128(&arena[16384], p->l_ext);
        areion_pq_faest_transpose_arena128(&arena[16384U + lane_bytes], p->l_ext);
        bit_tags0 = (const uint8_t (*)[16])(void *)&arena[16384];
        bit_tags1 = (const uint8_t (*)[16])(void *)&arena[16384U + lane_bytes];
        asura_faest_eval_quicksilver256(
            p, m_pub, tweak16, c_pub, w_full,
            bit_tags0, bit_tags1,
            0, zero_delta, chi, a1_acc, a0_acc);
        areion_pq_faest_fold_mask256(q_mask, bit_tags0, bit_tags1, 8U * p->l_bytes);
        for (i = 0U; i < 32U; i++) {
            uint8_t u_mask_byte = u0[p->l_bytes + i];
            qs_u[i] = (uint8_t)(a1_acc[i] ^ u_mask_byte);
            d_ext[p->l_bytes + i] = qs_u[i];
            w_poly[i] = (uint8_t)(a0_acc[i] ^ q_mask[i]);
        }
        areion_pq_secure_wipe(a1_acc, sizeof(a1_acc));
        areion_pq_secure_wipe(a0_acc, sizeof(a0_acc));
        areion_pq_secure_wipe(q_mask, sizeof(q_mask));
    }

    memcpy(&sig_out[32], d_ext, (size_t)p->l_ext);

    memcpy(&delta_in[0], chi, (size_t)p->lambda);
    memcpy(&delta_in[p->lambda], qs_u, (size_t)p->lambda);
    memcpy(&delta_in[2U * (size_t)p->lambda], w_poly, (size_t)p->lambda);
    areion_pq_kdf_expand_body(
        delta, (size_t)p->lambda,
        delta_in, 3U * (size_t)p->lambda,
        salt, 32U);
    AREION_PQ_TIMECOP_UNPOISON(delta, (size_t)p->lambda);

    com_off = off + (size_t)(8U * p->lambda) * (size_t)p->lambda;
    bit_off = 0U;
    for (t = 0U; t < p->tau; t++) {
        uint32_t dt = p->depths[t];
        uint32_t delta_t = 0U;

        for (b = 0U; b < dt; b++) {
            uint32_t g_bit = bit_off + b;
            if ((((uint32_t)delta[g_bit >> 3U] >> (g_bit & 7U)) & 1U) != 0U) {
                delta_t |= 1U << b;
            }
        }

        memcpy(path_node, &root_buf[32U + t * p->lambda], (size_t)p->lambda);
        for (lvl = 0U; lvl < dt; lvl++) {
            uint32_t parent_idx = delta_t >> (dt - lvl);
            uint32_t bit = (delta_t >> (dt - 1U - lvl)) & 1U;
            areion_pq_faest_expand_node(p->lambda, salt, t, lvl, parent_idx, path_node, c0, c1);
            if (bit == 0U) {
                memcpy(&sig_out[off], c1, (size_t)p->lambda);
                memcpy(path_node, c0, (size_t)p->lambda);
            } else {
                memcpy(&sig_out[off], c0, (size_t)p->lambda);
                memcpy(path_node, c1, (size_t)p->lambda);
            }
            off += (size_t)p->lambda;
        }

        if (t < p->tau - 1U) {
            areion_pq_faest_expand_leaf(
                p->lambda, p->l_ext, salt, t, delta_t, path_node,
                NULL, &sig_out[com_off + (size_t)t * (size_t)p->lambda]);
        } else {
            memcpy(&sig_out[com_off + (size_t)t * (size_t)p->lambda], delta, (size_t)p->lambda);
        }
        bit_off += dt;
    }

    areion_pq_secure_wipe(path_node, sizeof(path_node));
    areion_pq_secure_wipe(c0, sizeof(c0));
    areion_pq_secure_wipe(c1, sizeof(c1));
    areion_pq_secure_wipe(k32, sizeof(k32));
    areion_pq_secure_wipe(p_seed, sizeof(p_seed));
    areion_pq_secure_wipe(c_pub, sizeof(c_pub));
    areion_pq_secure_wipe(pk_bytes, sizeof(pk_bytes));
    areion_pq_secure_wipe(tweak16, sizeof(tweak16));
    areion_pq_secure_wipe(m_pub, sizeof(m_pub));
    areion_pq_secure_wipe(w_full, sizeof(w_full));
    areion_pq_secure_wipe(opt_local, sizeof(opt_local));
    areion_pq_secure_wipe(root_buf, sizeof(root_buf));
    areion_pq_secure_wipe(salt, sizeof(salt));
    areion_pq_secure_wipe(u0, sizeof(u0));
    areion_pq_secure_wipe(h_trees, sizeof(h_trees));
    areion_pq_secure_wipe(row_j, sizeof(row_j));
    areion_pq_secure_wipe(ut, sizeof(ut));
    areion_pq_secure_wipe(d_ext, sizeof(d_ext));
    areion_pq_secure_wipe(chi, sizeof(chi));
    areion_pq_secure_wipe(qs_u, sizeof(qs_u));
    areion_pq_secure_wipe(w_poly, sizeof(w_poly));
    areion_pq_secure_wipe(delta_in, sizeof(delta_in));
    areion_pq_secure_wipe(delta, sizeof(delta));
    areion_pq_secure_wipe(seed_iov, sizeof(seed_iov));
    areion_pq_secure_wipe(fs_iov, sizeof(fs_iov));
    areion_pq_wipe_software_stack();
}

static AREION_PQ_NOINLINE void asura_faest_sign_core_128(
    const asura_faest_params_t *p, uint8_t *sig_out,
    const uint8_t *sk, const uint8_t *msg, size_t msg_len, const uint8_t *opt_rand) {
    uint8_t arena[PQ_FAEST_ARENA128_BYTES];
    asura_faest_sign_core_impl(p, sig_out, sk, msg, msg_len, opt_rand, arena);
    areion_pq_secure_wipe(arena, sizeof(arena));
    areion_pq_wipe_software_stack();
}

static AREION_PQ_NOINLINE void asura_faest_sign_core_256(
    const asura_faest_params_t *p, uint8_t *sig_out,
    const uint8_t *sk, const uint8_t *msg, size_t msg_len, const uint8_t *opt_rand) {
    uint8_t arena[PQ_FAEST_ARENA256_BYTES];
    asura_faest_sign_core_impl(p, sig_out, sk, msg, msg_len, opt_rand, arena);
    areion_pq_secure_wipe(arena, sizeof(arena));
    areion_pq_wipe_software_stack();
}

static void asura_faest_sign_core(
    const asura_faest_params_t *p, uint8_t *sig_out,
    const uint8_t *sk, const uint8_t *msg, size_t msg_len, const uint8_t *opt_rand) {
    if (p->lambda == 16U) {
        asura_faest_sign_core_128(p, sig_out, sk, msg, msg_len, opt_rand);
    } else {
        asura_faest_sign_core_256(p, sig_out, sk, msg, msg_len, opt_rand);
    }
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE int asura_faest_verify_core_impl(
    const asura_faest_params_t *p,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig,
    uint8_t *arena) {
    uint8_t p_seed[32], c_pub[32], tweak16[16], m_pub[32], salt[32];
    const uint8_t *d_ext, *d_witness, *qs_u, *delta_sig;
    size_t c_off, sib_off, com_off, cur_sib_off;
    size_t nodes_bytes = (size_t)1024U * (size_t)p->lambda;
    uint8_t *cur_nodes = &arena[0];
    uint8_t *v_rows_base = &arena[nodes_bytes];
    uint8_t h_trees[32][32], row_j[416], c0[32], c1[32];
    uint8_t chi[32], w_verif[32], delta_in[96], delta_prime[32];
    areion_pq_iov_t fs_iov[6];
    uint32_t bit_off, t, lvl, rev, j, b, i;
    int ok;

    if (p->k_bytes == 16U) {
        memcpy(&p_seed[0], &pk[0], 16U);
        memcpy(&p_seed[16], &pk[0], 16U);
        memcpy(c_pub, &pk[16], 32U);
    } else {
        memcpy(p_seed, &pk[0], 32U);
        memcpy(c_pub, &pk[32], 32U);
    }
    asura_faest_derive_tm(tweak16, m_pub, p_seed);

    memcpy(salt, &sig[0], 32U);
    d_ext = &sig[32];
    d_witness = &d_ext[0];
    qs_u = &d_ext[p->l_bytes];

    c_off = 32U + (size_t)p->l_ext;
    sib_off = c_off + (size_t)(p->tau - 1U) * (size_t)p->l_ext;
    com_off = sib_off + (size_t)(8U * p->lambda) * (size_t)p->lambda;
    delta_sig = &sig[com_off + (size_t)(p->tau - 1U) * (size_t)p->lambda];

    memset(v_rows_base, 0, (size_t)(8U * p->lambda) * (size_t)p->l_ext);
    memset(h_trees, 0, sizeof(h_trees));
    cur_sib_off = sib_off;
    bit_off = 0U;

    for (t = 0U; t < p->tau; t++) {
        uint32_t dt = p->depths[t];
        uint32_t nt = 1U << dt;
        uint32_t delta_t = 0U;

        for (b = 0U; b < dt; b++) {
            uint32_t g_bit = bit_off + b;
            if ((((uint32_t)delta_sig[g_bit >> 3U] >> (g_bit & 7U)) & 1U) != 0U) {
                delta_t |= 1U << b;
            }
        }

        for (lvl = 0U; lvl < dt; lvl++) {
            uint32_t num_nodes = 1U << lvl;
            uint32_t missing_parent = delta_t >> (dt - lvl);
            uint32_t prefix = delta_t >> (dt - 1U - lvl);
            uint32_t sib_idx = prefix ^ 1U;

            for (rev = num_nodes; rev > 0U; rev--) {
                uint32_t idx = rev - 1U;
                if (idx == missing_parent) {
                    continue;
                }
                areion_pq_faest_expand_node(
                    p->lambda, salt, t, lvl, idx,
                    &cur_nodes[(size_t)idx * (size_t)p->lambda],
                    c0, c1);
                memcpy(&cur_nodes[(size_t)(2U * idx) * (size_t)p->lambda], c0, (size_t)p->lambda);
                memcpy(&cur_nodes[(size_t)(2U * idx + 1U) * (size_t)p->lambda], c1, (size_t)p->lambda);
            }
            memset(&cur_nodes[(size_t)prefix * (size_t)p->lambda], 0, (size_t)p->lambda);
            memcpy(
                &cur_nodes[(size_t)sib_idx * (size_t)p->lambda],
                &sig[cur_sib_off], (size_t)p->lambda);
            cur_sib_off += (size_t)p->lambda;
        }

        for (j = 0U; j < nt; j++) {
            uint32_t diff;
            uint8_t *com_slot = (t < p->tau - 1U) ? &cur_nodes[(size_t)j * (size_t)p->lambda] : NULL;
            if (j == delta_t) {
                if (com_slot != NULL) {
                    memcpy(
                        com_slot,
                        &sig[com_off + (size_t)t * (size_t)p->lambda],
                        (size_t)p->lambda);
                }
                continue;
            }
            areion_pq_faest_expand_leaf(
                p->lambda, p->l_ext, salt, t, j,
                &cur_nodes[(size_t)j * (size_t)p->lambda],
                row_j, com_slot);
            diff = j ^ delta_t;
            for (b = 0U; b < dt; b++) {
                if (((diff >> b) & 1U) != 0U) {
                    uint8_t *v_row = &v_rows_base[(size_t)(bit_off + b) * (size_t)p->l_ext];
                    areion_pq_dispatch_vole_xor_row_nowipe(v_row, row_j, (size_t)p->l_ext);
                }
            }
        }

        for (b = 0U; b < dt; b++) {
            if (((delta_t >> b) & 1U) != 0U) {
                uint8_t *v_row = &v_rows_base[(size_t)(bit_off + b) * (size_t)p->l_ext];
                if (t > 0U) {
                    const uint8_t *ct = &sig[c_off + (size_t)(t - 1U) * (size_t)p->l_ext];
                    areion_pq_dispatch_vole_xor_row_nowipe(v_row, ct, (size_t)p->l_ext);
                }
                areion_pq_dispatch_vole_xor_row_nowipe(v_row, d_ext, (size_t)p->l_ext);
            }
        }

        if (t < p->tau - 1U) {
            areion_pq_kdf_expand_body(
                h_trees[t], 32U,
                cur_nodes, (size_t)nt * (size_t)p->lambda,
                salt, 32U);
        }
        bit_off += dt;
    }

    fs_iov[0].ptr = pk;
    fs_iov[0].len = pk_len;
    fs_iov[1].ptr = msg;
    fs_iov[1].len = msg_len;
    fs_iov[2].ptr = salt;
    fs_iov[2].len = 32U;
    fs_iov[3].ptr = &h_trees[0][0];
    fs_iov[3].len = (size_t)(p->tau - 1U) * 32U;
    fs_iov[4].ptr = d_witness;
    fs_iov[4].len = (size_t)p->l_bytes;
    fs_iov[5].ptr = &sig[c_off];
    fs_iov[5].len = sib_off - c_off;
    areion_pq_kdf_expand_iov(
        fs_iov, 6U,
        (const uint8_t *)"FAEST-ASURA-FS-CHI", 18U,
        chi, (size_t)p->lambda);
    chi[0] |= 0x01U;

    memset(w_verif, 0, sizeof(w_verif));

    if (p->lambda == 16U) {
        uint8_t delta_lane[16], a1_unused[16], bv_acc[16], v_mask[16];
        const uint8_t (*bit_tags0)[16];
        areion_pq_faest_transpose_arena128(arena, p->l_ext);
        bit_tags0 = (const uint8_t (*)[16])(void *)&arena[0];
        memcpy(delta_lane, &delta_sig[0], 16U);
        asura_faest_eval_quicksilver128(
            p, m_pub, tweak16, c_pub, NULL,
            bit_tags0, 1, delta_lane, chi, a1_unused, bv_acc);
        areion_pq_faest_fold_mask128(v_mask, bit_tags0, 8U * p->l_bytes);
        for (i = 0U; i < 16U; i++) {
            w_verif[i] = (uint8_t)(bv_acc[i] ^ v_mask[i]);
        }
        areion_pq_secure_wipe(delta_lane, sizeof(delta_lane));
        areion_pq_secure_wipe(a1_unused, sizeof(a1_unused));
        areion_pq_secure_wipe(bv_acc, sizeof(bv_acc));
        areion_pq_secure_wipe(v_mask, sizeof(v_mask));
    } else {
        uint8_t delta_full[32], a1_unused[32], bv_acc[32], v_mask[32];
        size_t lane_bytes = (size_t)128U * (size_t)p->l_ext;
        const uint8_t (*bit_tags0)[16];
        const uint8_t (*bit_tags1)[16];
        areion_pq_faest_transpose_arena128(&arena[16384], p->l_ext);
        areion_pq_faest_transpose_arena128(&arena[16384U + lane_bytes], p->l_ext);
        bit_tags0 = (const uint8_t (*)[16])(void *)&arena[16384];
        bit_tags1 = (const uint8_t (*)[16])(void *)&arena[16384U + lane_bytes];
        memcpy(delta_full, &delta_sig[0], 32U);
        asura_faest_eval_quicksilver256(
            p, m_pub, tweak16, c_pub, NULL,
            bit_tags0, bit_tags1,
            1, delta_full, chi, a1_unused, bv_acc);
        areion_pq_faest_fold_mask256(v_mask, bit_tags0, bit_tags1, 8U * p->l_bytes);
        for (i = 0U; i < 32U; i++) {
            w_verif[i] = (uint8_t)(bv_acc[i] ^ v_mask[i]);
        }
        areion_pq_secure_wipe(delta_full, sizeof(delta_full));
        areion_pq_secure_wipe(a1_unused, sizeof(a1_unused));
        areion_pq_secure_wipe(bv_acc, sizeof(bv_acc));
        areion_pq_secure_wipe(v_mask, sizeof(v_mask));
    }

    memcpy(&delta_in[0], chi, (size_t)p->lambda);
    memcpy(&delta_in[p->lambda], qs_u, (size_t)p->lambda);
    memcpy(&delta_in[2U * (size_t)p->lambda], w_verif, (size_t)p->lambda);
    areion_pq_kdf_expand_body(
        delta_prime, (size_t)p->lambda,
        delta_in, 3U * (size_t)p->lambda,
        salt, 32U);

    ok = areion_pq_ct_eq(delta_sig, delta_prime, (size_t)p->lambda);

    areion_pq_secure_wipe(p_seed, sizeof(p_seed));
    areion_pq_secure_wipe(c_pub, sizeof(c_pub));
    areion_pq_secure_wipe(tweak16, sizeof(tweak16));
    areion_pq_secure_wipe(m_pub, sizeof(m_pub));
    areion_pq_secure_wipe(salt, sizeof(salt));
    areion_pq_secure_wipe(fs_iov, sizeof(fs_iov));
    areion_pq_secure_wipe(c0, sizeof(c0));
    areion_pq_secure_wipe(c1, sizeof(c1));
    areion_pq_secure_wipe(h_trees, sizeof(h_trees));
    areion_pq_secure_wipe(row_j, sizeof(row_j));
    areion_pq_secure_wipe(chi, sizeof(chi));
    areion_pq_secure_wipe(w_verif, sizeof(w_verif));
    areion_pq_secure_wipe(delta_in, sizeof(delta_in));
    areion_pq_secure_wipe(delta_prime, sizeof(delta_prime));
    areion_pq_wipe_software_stack();
    return ok;
}

static AREION_PQ_NOINLINE int asura_faest_verify_core_128(
    const asura_faest_params_t *p,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig) {
    uint8_t arena[PQ_FAEST_ARENA128_BYTES];
    int ok = asura_faest_verify_core_impl(p, pk, pk_len, msg, msg_len, sig, arena);
    areion_pq_secure_wipe(arena, sizeof(arena));
    areion_pq_wipe_software_stack();
    return ok;
}

static AREION_PQ_NOINLINE int asura_faest_verify_core_256(
    const asura_faest_params_t *p,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig) {
    uint8_t arena[PQ_FAEST_ARENA256_BYTES];
    int ok = asura_faest_verify_core_impl(p, pk, pk_len, msg, msg_len, sig, arena);
    areion_pq_secure_wipe(arena, sizeof(arena));
    areion_pq_wipe_software_stack();
    return ok;
}

static int asura_faest_verify_core(
    const asura_faest_params_t *p,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig) {
    int ok;
    if (p->lambda == 16U) {
        ok = asura_faest_verify_core_128(p, pk, pk_len, msg, msg_len, sig);
    } else {
        ok = asura_faest_verify_core_256(p, pk, pk_len, msg, msg_len, sig);
    }
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
    return ok;
}

void areion_pq_faest_asura_keygen128s(
    uint8_t pk[AREION_PQ_FAEST_ASURA128_PK_SIZE],
    uint8_t sk[AREION_PQ_FAEST_ASURA128_SK_SIZE],
    const uint8_t seed[AREION_PQ_FAEST_ASURA128_SEED_SIZE]) {
    asura_faest_keygen128_core(pk, sk, seed);
}

void areion_pq_faest_asura_sign128s(
    uint8_t sig[AREION_PQ_FAEST_ASURA128S_SIG_SIZE],
    const uint8_t sk[AREION_PQ_FAEST_ASURA128_SK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t opt_rand[16]) {
    asura_faest_sign_core(&asura_faest_params_128s, sig, sk, msg, msg_len, opt_rand);
}

int areion_pq_faest_asura_verify128s(
    const uint8_t pk[AREION_PQ_FAEST_ASURA128_PK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[AREION_PQ_FAEST_ASURA128S_SIG_SIZE]) {
    return asura_faest_verify_core(&asura_faest_params_128s, pk, AREION_PQ_FAEST_ASURA128_PK_SIZE, msg, msg_len, sig);
}

void areion_pq_faest_asura_keygen128f(
    uint8_t pk[AREION_PQ_FAEST_ASURA128_PK_SIZE],
    uint8_t sk[AREION_PQ_FAEST_ASURA128_SK_SIZE],
    const uint8_t seed[AREION_PQ_FAEST_ASURA128_SEED_SIZE]) {
    asura_faest_keygen128_core(pk, sk, seed);
}

void areion_pq_faest_asura_sign128f(
    uint8_t sig[AREION_PQ_FAEST_ASURA128F_SIG_SIZE],
    const uint8_t sk[AREION_PQ_FAEST_ASURA128_SK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t opt_rand[16]) {
    asura_faest_sign_core(&asura_faest_params_128f, sig, sk, msg, msg_len, opt_rand);
}

int areion_pq_faest_asura_verify128f(
    const uint8_t pk[AREION_PQ_FAEST_ASURA128_PK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[AREION_PQ_FAEST_ASURA128F_SIG_SIZE]) {
    return asura_faest_verify_core(&asura_faest_params_128f, pk, AREION_PQ_FAEST_ASURA128_PK_SIZE, msg, msg_len, sig);
}

void areion_pq_faest_asura_keygen256s(
    uint8_t pk[AREION_PQ_FAEST_ASURA256_PK_SIZE],
    uint8_t sk[AREION_PQ_FAEST_ASURA256_SK_SIZE],
    const uint8_t seed[AREION_PQ_FAEST_ASURA256_SEED_SIZE]) {
    asura_faest_keygen256_core(pk, sk, seed);
}

void areion_pq_faest_asura_sign256s(
    uint8_t sig[AREION_PQ_FAEST_ASURA256S_SIG_SIZE],
    const uint8_t sk[AREION_PQ_FAEST_ASURA256_SK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t opt_rand[32]) {
    asura_faest_sign_core(&asura_faest_params_256s, sig, sk, msg, msg_len, opt_rand);
}

int areion_pq_faest_asura_verify256s(
    const uint8_t pk[AREION_PQ_FAEST_ASURA256_PK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[AREION_PQ_FAEST_ASURA256S_SIG_SIZE]) {
    return asura_faest_verify_core(&asura_faest_params_256s, pk, AREION_PQ_FAEST_ASURA256_PK_SIZE, msg, msg_len, sig);
}

void areion_pq_faest_asura_keygen256f(
    uint8_t pk[AREION_PQ_FAEST_ASURA256_PK_SIZE],
    uint8_t sk[AREION_PQ_FAEST_ASURA256_SK_SIZE],
    const uint8_t seed[AREION_PQ_FAEST_ASURA256_SEED_SIZE]) {
    asura_faest_keygen256_core(pk, sk, seed);
}

void areion_pq_faest_asura_sign256f(
    uint8_t sig[AREION_PQ_FAEST_ASURA256F_SIG_SIZE],
    const uint8_t sk[AREION_PQ_FAEST_ASURA256_SK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t opt_rand[32]) {
    asura_faest_sign_core(&asura_faest_params_256f, sig, sk, msg, msg_len, opt_rand);
}

int areion_pq_faest_asura_verify256f(
    const uint8_t pk[AREION_PQ_FAEST_ASURA256_PK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[AREION_PQ_FAEST_ASURA256F_SIG_SIZE]) {
    return asura_faest_verify_core(&asura_faest_params_256f, pk, AREION_PQ_FAEST_ASURA256_PK_SIZE, msg, msg_len, sig);
}

/* =========================================================================
 * 4. Track 2: SLH-DSA-ASURA (NIST FIPS 205 Stateless Hash-Based Signatures)
 * ========================================================================= */

#define ASURA_SLH_ADRS_WOTS_HASH  0U
#define ASURA_SLH_ADRS_WOTS_PK    1U
#define ASURA_SLH_ADRS_TREE       2U
#define ASURA_SLH_ADRS_FORS_TREE  3U
#define ASURA_SLH_ADRS_FORS_ROOTS 4U
#define ASURA_SLH_ADRS_WOTS_PRF   5U
#define ASURA_SLH_ADRS_FORS_PRF   6U

static inline void asura_slh_set_layer_address(uint8_t adrs[32], uint32_t layer) {
    areion_pq_store_be32(&adrs[0], layer);
}

static inline void asura_slh_set_tree_address(uint8_t adrs[32], uint64_t tree) {
    memset(&adrs[4], 0, 4U);
    areion_pq_store_be64(&adrs[8], tree);
}

static inline void asura_slh_set_type_and_clear(uint8_t adrs[32], uint32_t typ) {
    areion_pq_store_be32(&adrs[16], typ);
    memset(&adrs[20], 0, 12U);
}

static inline void asura_slh_set_key_pair_address(uint8_t adrs[32], uint32_t kp) {
    areion_pq_store_be32(&adrs[20], kp);
}

static inline uint32_t asura_slh_get_key_pair_address(const uint8_t adrs[32]) {
    return areion_pq_load_be32(&adrs[20]);
}

static inline void asura_slh_set_chain_address(uint8_t adrs[32], uint32_t chain) {
    areion_pq_store_be32(&adrs[24], chain);
}

static inline void asura_slh_set_tree_height(uint8_t adrs[32], uint32_t h) {
    areion_pq_store_be32(&adrs[24], h);
}

static inline void asura_slh_set_hash_address(uint8_t adrs[32], uint32_t hash) {
    areion_pq_store_be32(&adrs[28], hash);
}

static inline void asura_slh_set_tree_index(uint8_t adrs[32], uint32_t idx) {
    areion_pq_store_be32(&adrs[28], idx);
}

static const areion_pq_slh_params_t asura_slh_params_128f = { 16U, 66U, 22U, 3U,  6U, 33U, 35U, 34U, 0 };
static const areion_pq_slh_params_t asura_slh_params_128s = { 16U, 63U,  7U, 9U, 12U, 14U, 35U, 30U, 0 };
static const areion_pq_slh_params_t asura_slh_params_256f = { 32U, 68U, 17U, 4U,  9U, 35U, 67U, 49U, 0 };
static const areion_pq_slh_params_t asura_slh_params_256s = { 32U, 64U,  8U, 8U, 14U, 22U, 67U, 47U, 0 };

static inline void asura_slh_f128_rk(
    uint8_t out[16], const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t adrs[32], const uint8_t m1[16]) {
    uint8_t tweak16[16], in32[32], enc[32];
    areion_pq_slh_compact_adrs(tweak16, adrs);
    memcpy(&in32[0], m1, 16U);
    memcpy(&in32[16], pk_seed16, 16U);
    areion_asura_encrypt_rk(enc, in32, rk_pub, tweak16);
    asura_xor16(out, enc, m1);
    areion_pq_secure_wipe(tweak16, sizeof(tweak16));
    areion_pq_secure_wipe(in32, sizeof(in32));
    areion_pq_secure_wipe(enc, sizeof(enc));
}

static inline void asura_slh_f256_rk(
    uint8_t out[32], const uint8_t rk_pub[13][32],
    const uint8_t adrs[32], const uint8_t m1[32]) {
    uint8_t tweak16[16], enc[32];
    areion_pq_slh_compact_adrs(tweak16, adrs);
    areion_asura_encrypt_rk(enc, m1, rk_pub, tweak16);
    asura_xor32(out, enc, m1);
    areion_pq_secure_wipe(tweak16, sizeof(tweak16));
    areion_pq_secure_wipe(enc, sizeof(enc));
}

static AREION_PQ_NOINLINE void asura_slh_f128_body(
    uint8_t out[16], const uint8_t pk_seed[16], const uint8_t adrs[32], const uint8_t m1[16]) {
    uint8_t pk_seed32[32], rk_pub[13][32];
    asura_pad_key128(pk_seed32, pk_seed);
    areion_asura_expand_key(rk_pub, pk_seed32);
    asura_slh_f128_rk(out, pk_seed, (const uint8_t (*)[32])rk_pub, adrs, m1);
    areion_pq_secure_wipe(pk_seed32, sizeof(pk_seed32));
    areion_pq_secure_wipe(rk_pub, sizeof(rk_pub));
}

void areion_pq_slh_f_asura128(
    uint8_t out[16], const uint8_t pk_seed[16], const uint8_t adrs[32], const uint8_t m1[16]) {
    asura_slh_f128_body(out, pk_seed, adrs, m1);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE void asura_slh_f128x4_body(
    uint8_t out[4][16], const uint8_t pk_seed[16],
    const uint8_t adrs[4][32], const uint8_t m1[4][16]) {
    uint8_t pk_seed32[32], rk_pub[13][32], tweaks4[4][16], in4[4][32], enc4[4][32];
    unsigned int lane;

    asura_pad_key128(pk_seed32, pk_seed);
    areion_asura_expand_key(rk_pub, pk_seed32);
    for (lane = 0U; lane < 4U; lane++) {
        areion_pq_slh_compact_adrs(tweaks4[lane], adrs[lane]);
        memcpy(&in4[lane][0], m1[lane], 16U);
        memcpy(&in4[lane][16], pk_seed, 16U);
    }
    areion_asura_encryptx4_rk(
        enc4, (const uint8_t (*)[32])in4,
        (const uint8_t (*)[32])rk_pub, (const uint8_t (*)[16])tweaks4);
    for (lane = 0U; lane < 4U; lane++) {
        asura_xor16(out[lane], enc4[lane], m1[lane]);
    }

    areion_pq_secure_wipe(pk_seed32, sizeof(pk_seed32));
    areion_pq_secure_wipe(rk_pub, sizeof(rk_pub));
    areion_pq_secure_wipe(in4, sizeof(in4));
    areion_pq_secure_wipe(enc4, sizeof(enc4));
}

void areion_pq_slh_f_asura128x4(
    uint8_t out[4][16], const uint8_t pk_seed[16],
    const uint8_t adrs[4][32], const uint8_t m1[4][16]) {
    asura_slh_f128x4_body(out, pk_seed, adrs, m1);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE void asura_slh_f256_body(
    uint8_t out[32], const uint8_t pk_seed[32], const uint8_t adrs[32], const uint8_t m1[32]) {
    uint8_t rk_pub[13][32];
    areion_asura_expand_key(rk_pub, pk_seed);
    asura_slh_f256_rk(out, (const uint8_t (*)[32])rk_pub, adrs, m1);
    areion_pq_secure_wipe(rk_pub, sizeof(rk_pub));
}

void areion_pq_slh_f_asura256(
    uint8_t out[32], const uint8_t pk_seed[32], const uint8_t adrs[32], const uint8_t m1[32]) {
    asura_slh_f256_body(out, pk_seed, adrs, m1);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE void asura_slh_f256x4_body(
    uint8_t out[4][32], const uint8_t pk_seed[32],
    const uint8_t adrs[4][32], const uint8_t m1[4][32]) {
    uint8_t rk_pub[13][32], tweaks4[4][16], enc4[4][32];
    unsigned int lane;

    areion_asura_expand_key(rk_pub, pk_seed);
    for (lane = 0U; lane < 4U; lane++) {
        areion_pq_slh_compact_adrs(tweaks4[lane], adrs[lane]);
    }
    areion_asura_encryptx4_rk(
        enc4, m1, (const uint8_t (*)[32])rk_pub, (const uint8_t (*)[16])tweaks4);
    for (lane = 0U; lane < 4U; lane++) {
        asura_xor32(out[lane], enc4[lane], m1[lane]);
    }

    areion_pq_secure_wipe(rk_pub, sizeof(rk_pub));
    areion_pq_secure_wipe(enc4, sizeof(enc4));
}

void areion_pq_slh_f_asura256x4(
    uint8_t out[4][32], const uint8_t pk_seed[32],
    const uint8_t adrs[4][32], const uint8_t m1[4][32]) {
    asura_slh_f256x4_body(out, pk_seed, adrs, m1);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static void asura_slh_wots_chain_single(
    const areion_pq_slh_params_t *p, uint8_t out[32], const uint8_t x[32],
    uint32_t start, uint32_t steps,
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32], const uint8_t adrs[32]) {
    uint8_t cur[32], adrs_local[32];
    uint32_t s;

    memcpy(cur, x, 32U);
    memcpy(adrs_local, adrs, 32U);
    for (s = start; s < start + steps; s++) {
        asura_slh_set_hash_address(adrs_local, s);
        if (p->n == 16U) {
            asura_slh_f128_rk(cur, pk_seed16, rk_pub, adrs_local, cur);
        } else {
            asura_slh_f256_rk(cur, rk_pub, adrs_local, cur);
        }
    }
    memcpy(out, cur, 32U);
    areion_pq_secure_wipe(cur, sizeof(cur));
    areion_pq_secure_wipe(adrs_local, sizeof(adrs_local));
}

static void asura_slh_wots_chain_x4(
    const areion_pq_slh_params_t *p,
    uint8_t cur4[4][32], const uint8_t ch_adrs4[4][32],
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint32_t starts[4], const uint32_t steps[4]) {
    const uint32_t n_bytes = p->n;
    uint8_t tweaks4[4][16], enc4[4][32];
    uint32_t max_steps = 0U;
    uint32_t lane, s;

    for (lane = 0U; lane < 4U; lane++) {
        if (steps[lane] > max_steps) {
            max_steps = steps[lane];
        }
        areion_pq_slh_compact_adrs(tweaks4[lane], ch_adrs4[lane]);
        if (n_bytes == 16U) {
            memcpy(&cur4[lane][16], pk_seed16, 16U);
        }
    }
    if (max_steps == 0U) {
        areion_pq_secure_wipe(tweaks4, sizeof(tweaks4));
        return;
    }

    for (s = 0U; s < max_steps; s++) {
        for (lane = 0U; lane < 4U; lane++) {
            uint32_t active_mask32 = 0U - ((s - steps[lane]) >> 31U);
            uint32_t h_addr = (starts[lane] + s) & active_mask32;
            tweaks4[lane][13] = (uint8_t)(h_addr >> 16U);
            tweaks4[lane][14] = (uint8_t)(h_addr >> 8U);
            tweaks4[lane][15] = (uint8_t)h_addr;
        }
        areion_asura_encryptx4_rk(
            enc4, (const uint8_t (*)[32])cur4, rk_pub, (const uint8_t (*)[16])tweaks4);
        for (lane = 0U; lane < 4U; lane++) {
            uint64_t mask64 = 0ULL - (uint64_t)((s - steps[lane]) >> 31U);
            asura_xor16_masked(&cur4[lane][0], &enc4[lane][0], mask64);
            if (n_bytes == 32U) {
                asura_xor16_masked(&cur4[lane][16], &enc4[lane][16], mask64);
            }
        }
    }

    areion_pq_secure_wipe(tweaks4, sizeof(tweaks4));
    areion_pq_secure_wipe(enc4, sizeof(enc4));
}

static void asura_slh_wots_pk_gen(
    const areion_pq_slh_params_t *p, uint8_t out[32],
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t k_pub[64], const uint8_t k_sk[64],
    const uint8_t adrs[32]) {
    static const uint32_t starts_zero[4] = { 0U, 0U, 0U, 0U };
    static const uint32_t steps_15[4] = { 15U, 15U, 15U, 15U };
    uint8_t tmp256[67 * 32];
    uint8_t tmp128[35 * 16];
    uint8_t sk_adrs[32], chain_adrs[32], wotspk_adrs[32];
    uint8_t keys4[4][64];
    uint8_t adrs4[4][32], ch_adrs4[4][32], cur4[4][32], sk[32], end_node[32];
    uint32_t i, lane;

    memset(tmp256, 0, sizeof(tmp256));
    memset(tmp128, 0, sizeof(tmp128));
    memcpy(sk_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(sk_adrs, ASURA_SLH_ADRS_WOTS_PRF);
    asura_slh_set_key_pair_address(sk_adrs, asura_slh_get_key_pair_address(adrs));
    memcpy(chain_adrs, adrs, 32U);
    for (lane = 0U; lane < 4U; lane++) {
        memcpy(keys4[lane], k_sk, 64U);
    }

    for (i = 0U; i + 4U <= p->wots_l; i += 4U) {
        for (lane = 0U; lane < 4U; lane++) {
            memcpy(adrs4[lane], sk_adrs, 32U);
            asura_slh_set_chain_address(adrs4[lane], i + lane);
            memcpy(ch_adrs4[lane], chain_adrs, 32U);
            asura_slh_set_chain_address(ch_adrs4[lane], i + lane);
        }
        areion_soem256x4(cur4, (const uint8_t (*)[64])keys4, (const uint8_t (*)[32])adrs4);
        asura_slh_wots_chain_x4(
            p, cur4, (const uint8_t (*)[32])ch_adrs4,
            pk_seed16, rk_pub, starts_zero, steps_15);
        for (lane = 0U; lane < 4U; lane++) {
            if (p->n == 16U) {
                memcpy(&tmp128[16U * (size_t)(i + lane)], cur4[lane], 16U);
            } else {
                memcpy(&tmp256[32U * (size_t)(i + lane)], cur4[lane], 32U);
            }
        }
    }

    memset(sk, 0, sizeof(sk));
    for (; i < p->wots_l; i++) {
        asura_slh_set_chain_address(sk_adrs, i);
        if (p->n == 16U) {
            areion_pq_slh_prf128_core(sk, k_sk, sk_adrs);
        } else {
            areion_pq_slh_prf256_core(sk, k_sk, sk_adrs);
        }
        asura_slh_set_chain_address(chain_adrs, i);
        asura_slh_wots_chain_single(p, end_node, sk, 0U, 15U, pk_seed16, rk_pub, chain_adrs);
        if (p->n == 16U) {
            memcpy(&tmp128[16U * (size_t)i], end_node, 16U);
        } else {
            memcpy(&tmp256[32U * (size_t)i], end_node, 32U);
        }
    }

    memcpy(wotspk_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(wotspk_adrs, ASURA_SLH_ADRS_WOTS_PK);
    asura_slh_set_key_pair_address(wotspk_adrs, asura_slh_get_key_pair_address(adrs));
    memset(out, 0, 32U);
    if (p->n == 16U) {
        areion_pq_slh_tl128_core(out, k_pub, wotspk_adrs, tmp128, (size_t)p->wots_l);
    } else {
        areion_pq_slh_tl256_core(out, k_pub, wotspk_adrs, tmp256, (size_t)p->wots_l);
    }

    areion_pq_secure_wipe(keys4, sizeof(keys4));
    areion_pq_secure_wipe(cur4, sizeof(cur4));
    areion_pq_secure_wipe(sk, sizeof(sk));
    areion_pq_secure_wipe(end_node, sizeof(end_node));
    areion_pq_secure_wipe(tmp256, sizeof(tmp256));
    areion_pq_secure_wipe(tmp128, sizeof(tmp128));
}

static void asura_slh_wots_sign(
    const areion_pq_slh_params_t *p, const uint8_t *m,
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t k_sk[64], const uint8_t adrs[32], uint8_t *sig_out) {
    static const uint32_t starts_zero[4] = { 0U, 0U, 0U, 0U };
    uint32_t msg_nibbles[67];
    uint8_t sk_adrs[32], chain_adrs[32], sk[32], node[32];
    uint8_t keys4[4][64];
    uint8_t adrs4[4][32], ch_adrs4[4][32], cur4[4][32];
    uint32_t i, lane;

    areion_pq_slh_wots_msg_nibbles(p, m, msg_nibbles);
    memcpy(sk_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(sk_adrs, ASURA_SLH_ADRS_WOTS_PRF);
    asura_slh_set_key_pair_address(sk_adrs, asura_slh_get_key_pair_address(adrs));
    memcpy(chain_adrs, adrs, 32U);
    for (lane = 0U; lane < 4U; lane++) {
        memcpy(keys4[lane], k_sk, 64U);
    }

    for (i = 0U; i + 4U <= p->wots_l; i += 4U) {
        for (lane = 0U; lane < 4U; lane++) {
            memcpy(adrs4[lane], sk_adrs, 32U);
            asura_slh_set_chain_address(adrs4[lane], i + lane);
            memcpy(ch_adrs4[lane], chain_adrs, 32U);
            asura_slh_set_chain_address(ch_adrs4[lane], i + lane);
        }
        areion_soem256x4(cur4, (const uint8_t (*)[64])keys4, (const uint8_t (*)[32])adrs4);
        asura_slh_wots_chain_x4(
            p, cur4, (const uint8_t (*)[32])ch_adrs4,
            pk_seed16, rk_pub, starts_zero, &msg_nibbles[i]);
        for (lane = 0U; lane < 4U; lane++) {
            memcpy(&sig_out[(size_t)(i + lane) * (size_t)p->n], cur4[lane], (size_t)p->n);
        }
    }

    memset(sk, 0, sizeof(sk));
    for (; i < p->wots_l; i++) {
        asura_slh_set_chain_address(sk_adrs, i);
        if (p->n == 16U) {
            areion_pq_slh_prf128_core(sk, k_sk, sk_adrs);
        } else {
            areion_pq_slh_prf256_core(sk, k_sk, sk_adrs);
        }
        asura_slh_set_chain_address(chain_adrs, i);
        asura_slh_wots_chain_single(p, node, sk, 0U, msg_nibbles[i], pk_seed16, rk_pub, chain_adrs);
        memcpy(&sig_out[(size_t)i * (size_t)p->n], node, (size_t)p->n);
    }

    areion_pq_secure_wipe(keys4, sizeof(keys4));
    areion_pq_secure_wipe(cur4, sizeof(cur4));
    areion_pq_secure_wipe(sk, sizeof(sk));
    areion_pq_secure_wipe(node, sizeof(node));
    areion_pq_secure_wipe(msg_nibbles, sizeof(msg_nibbles));
}

static void asura_slh_wots_pk_from_sig(
    const areion_pq_slh_params_t *p, uint8_t out[32], const uint8_t *sig, const uint8_t *m,
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t k_pub[64], const uint8_t adrs[32]) {
    uint32_t msg_nibbles[67];
    uint8_t tmp256[67 * 32];
    uint8_t tmp128[35 * 16];
    uint8_t chain_adrs[32], wotspk_adrs[32], sig_node[32], end_node[32];
    uint8_t ch_adrs4[4][32], cur4[4][32];
    uint32_t starts4[4], steps4[4];
    uint32_t i, lane;

    areion_pq_slh_wots_msg_nibbles(p, m, msg_nibbles);
    memcpy(chain_adrs, adrs, 32U);

    for (i = 0U; i + 4U <= p->wots_l; i += 4U) {
        memset(cur4, 0, sizeof(cur4));
        for (lane = 0U; lane < 4U; lane++) {
            uint32_t st = msg_nibbles[i + lane];
            starts4[lane] = st;
            steps4[lane] = 15U - st;
            memcpy(cur4[lane], &sig[(size_t)(i + lane) * (size_t)p->n], (size_t)p->n);
            memcpy(ch_adrs4[lane], chain_adrs, 32U);
            asura_slh_set_chain_address(ch_adrs4[lane], i + lane);
        }
        asura_slh_wots_chain_x4(
            p, cur4, (const uint8_t (*)[32])ch_adrs4,
            pk_seed16, rk_pub, starts4, steps4);
        for (lane = 0U; lane < 4U; lane++) {
            if (p->n == 16U) {
                memcpy(&tmp128[16U * (size_t)(i + lane)], cur4[lane], 16U);
            } else {
                memcpy(&tmp256[32U * (size_t)(i + lane)], cur4[lane], 32U);
            }
        }
    }

    for (; i < p->wots_l; i++) {
        uint32_t step = msg_nibbles[i];
        memset(sig_node, 0, sizeof(sig_node));
        memcpy(sig_node, &sig[(size_t)i * (size_t)p->n], (size_t)p->n);
        asura_slh_set_chain_address(chain_adrs, i);
        asura_slh_wots_chain_single(p, end_node, sig_node, step, 15U - step, pk_seed16, rk_pub, chain_adrs);
        if (p->n == 16U) {
            memcpy(&tmp128[16U * (size_t)i], end_node, 16U);
        } else {
            memcpy(&tmp256[32U * (size_t)i], end_node, 32U);
        }
    }

    memcpy(wotspk_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(wotspk_adrs, ASURA_SLH_ADRS_WOTS_PK);
    asura_slh_set_key_pair_address(wotspk_adrs, asura_slh_get_key_pair_address(adrs));
    memset(out, 0, 32U);
    if (p->n == 16U) {
        areion_pq_slh_tl128_core(out, k_pub, wotspk_adrs, tmp128, (size_t)p->wots_l);
    } else {
        areion_pq_slh_tl256_core(out, k_pub, wotspk_adrs, tmp256, (size_t)p->wots_l);
    }
}

static void asura_slh_xmss_node(
    const areion_pq_slh_params_t *p, uint8_t out[32],
    uint32_t idx, uint32_t z,
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t k_pub[64], const uint8_t k_sk[64],
    const uint8_t adrs[32]) {
    uint8_t stack_node[12][32];
    uint32_t stack_h[12];
    uint8_t leaf_adrs[32], tree_adrs[32], node[32];
    uint32_t num_leaves = 1U << z;
    uint32_t base_leaf = idx * num_leaves;
    uint32_t top = 0U;
    uint32_t l;

    memcpy(tree_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(tree_adrs, ASURA_SLH_ADRS_TREE);

    for (l = 0U; l < num_leaves; l++) {
        uint32_t h = 0U;
        uint32_t j = l;
        memcpy(leaf_adrs, adrs, 32U);
        asura_slh_set_type_and_clear(leaf_adrs, ASURA_SLH_ADRS_WOTS_HASH);
        asura_slh_set_key_pair_address(leaf_adrs, base_leaf + l);
        asura_slh_wots_pk_gen(p, node, pk_seed16, rk_pub, k_pub, k_sk, leaf_adrs);

        while (top > 0U && stack_h[top - 1U] == h) {
            top--;
            h++;
            j >>= 1U;
            asura_slh_set_tree_height(tree_adrs, h);
            asura_slh_set_tree_index(tree_adrs, (idx << (z - h)) + j);
            areion_pq_slh_tree_hash(p, node, stack_node[top], node, pk_seed16, k_pub, tree_adrs);
        }
        memcpy(stack_node[top], node, 32U);
        stack_h[top] = h;
        top++;
    }
    memcpy(out, stack_node[0], 32U);
    areion_pq_secure_wipe(stack_node, sizeof(stack_node));
    areion_pq_secure_wipe(node, sizeof(node));
}

static void asura_slh_xmss_sign(
    const areion_pq_slh_params_t *p, uint8_t root_out[32],
    const uint8_t m[32], uint32_t idx,
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t k_pub[64], const uint8_t k_sk[64],
    const uint8_t adrs[32], uint8_t *sig_out) {
    uint8_t stack_node[12][32];
    uint32_t stack_h[12];
    uint8_t leaf_adrs[32], tree_adrs[32], wots_adrs[32], node[32];
    uint32_t num_leaves = 1U << p->hp;
    size_t wots_sig_bytes = (size_t)p->wots_l * (size_t)p->n;
    uint32_t top = 0U;
    uint32_t l;

    memcpy(wots_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(wots_adrs, ASURA_SLH_ADRS_WOTS_HASH);
    asura_slh_set_key_pair_address(wots_adrs, idx);
    asura_slh_wots_sign(p, m, pk_seed16, rk_pub, k_sk, wots_adrs, sig_out);

    memcpy(tree_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(tree_adrs, ASURA_SLH_ADRS_TREE);

    for (l = 0U; l < num_leaves; l++) {
        uint32_t h = 0U;
        uint32_t j = l;
        memcpy(leaf_adrs, adrs, 32U);
        asura_slh_set_type_and_clear(leaf_adrs, ASURA_SLH_ADRS_WOTS_HASH);
        asura_slh_set_key_pair_address(leaf_adrs, l);
        asura_slh_wots_pk_gen(p, node, pk_seed16, rk_pub, k_pub, k_sk, leaf_adrs);

        if (j == (idx ^ 1U)) {
            memcpy(&sig_out[wots_sig_bytes], node, (size_t)p->n);
        }
        while (top > 0U && stack_h[top - 1U] == h) {
            top--;
            h++;
            j >>= 1U;
            asura_slh_set_tree_height(tree_adrs, h);
            asura_slh_set_tree_index(tree_adrs, j);
            areion_pq_slh_tree_hash(p, node, stack_node[top], node, pk_seed16, k_pub, tree_adrs);
            if (h < p->hp && j == ((idx >> h) ^ 1U)) {
                memcpy(&sig_out[wots_sig_bytes + (size_t)h * (size_t)p->n], node, (size_t)p->n);
            }
        }
        memcpy(stack_node[top], node, 32U);
        stack_h[top] = h;
        top++;
    }
    memcpy(root_out, stack_node[0], 32U);
    areion_pq_secure_wipe(stack_node, sizeof(stack_node));
    areion_pq_secure_wipe(node, sizeof(node));
}

static void asura_slh_xmss_pk_from_sig(
    const areion_pq_slh_params_t *p, uint8_t out[32],
    uint32_t idx, const uint8_t *sig, const uint8_t m[32],
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t k_pub[64], const uint8_t adrs[32]) {
    uint8_t wots_adrs[32], tree_adrs[32], node[32], auth_k[32];
    size_t wots_sig_bytes = (size_t)p->wots_l * (size_t)p->n;
    uint32_t k;

    memcpy(wots_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(wots_adrs, ASURA_SLH_ADRS_WOTS_HASH);
    asura_slh_set_key_pair_address(wots_adrs, idx);
    asura_slh_wots_pk_from_sig(p, node, sig, m, pk_seed16, rk_pub, k_pub, wots_adrs);

    memcpy(tree_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(tree_adrs, ASURA_SLH_ADRS_TREE);

    for (k = 0U; k < p->hp; k++) {
        memset(auth_k, 0, sizeof(auth_k));
        memcpy(auth_k, &sig[wots_sig_bytes + (size_t)k * (size_t)p->n], (size_t)p->n);
        asura_slh_set_tree_height(tree_adrs, k + 1U);
        asura_slh_set_tree_index(tree_adrs, idx >> (k + 1U));
        if (((idx >> k) & 1U) == 0U) {
            areion_pq_slh_tree_hash(p, node, node, auth_k, pk_seed16, k_pub, tree_adrs);
        } else {
            areion_pq_slh_tree_hash(p, node, auth_k, node, pk_seed16, k_pub, tree_adrs);
        }
    }
    memcpy(out, node, 32U);
}

static void asura_slh_fors_sign(
    const areion_pq_slh_params_t *p, uint8_t root_out[32],
    const uint8_t *md, const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t k_pub[64], const uint8_t k_sk[64],
    const uint8_t adrs[32], uint8_t *sig_out) {
    const uint32_t n_bytes = p->n;
    uint32_t indices[35];
    uint8_t roots256[35 * 32];
    uint8_t roots128[35 * 16];
    uint8_t stack_node[16][32];
    uint32_t stack_h[16];
    uint8_t sk_adrs[32], tree_adrs[32], forspk_adrs[32], node[32];
    uint8_t keys4[4][64];
    uint8_t sk_adrs4[4][32], sk4[4][32], in4[4][32], enc4[4][32], tweaks4[4][16];
    uint32_t num_leaves = 1U << p->a;
    uint32_t i, l_base, lane;

    areion_pq_slh_base2b(md, p->a, indices, p->k);
    for (lane = 0U; lane < 4U; lane++) {
        memcpy(keys4[lane], k_sk, 64U);
        if (n_bytes == 16U) {
            memcpy(&in4[lane][16], pk_seed16, 16U);
        }
    }

    for (i = 0U; i < p->k; i++) {
        uint32_t tree_offset = i << p->a;
        uint32_t idx = indices[i];
        size_t sig_tree_off = (size_t)i * (size_t)(p->a + 1U) * (size_t)n_bytes;
        size_t auth_off = sig_tree_off + (size_t)n_bytes;
        uint32_t top = 0U;

        memcpy(sk_adrs, adrs, 32U);
        asura_slh_set_type_and_clear(sk_adrs, ASURA_SLH_ADRS_FORS_PRF);
        asura_slh_set_key_pair_address(sk_adrs, asura_slh_get_key_pair_address(adrs));
        asura_slh_set_tree_height(sk_adrs, 0U);

        memcpy(tree_adrs, adrs, 32U);
        asura_slh_set_type_and_clear(tree_adrs, ASURA_SLH_ADRS_FORS_TREE);
        asura_slh_set_key_pair_address(tree_adrs, asura_slh_get_key_pair_address(adrs));

        for (l_base = 0U; l_base < num_leaves; l_base += 4U) {
            for (lane = 0U; lane < 4U; lane++) {
                uint32_t l = l_base + lane;
                memcpy(sk_adrs4[lane], sk_adrs, 32U);
                asura_slh_set_tree_index(sk_adrs4[lane], tree_offset + l);
                asura_slh_set_tree_height(tree_adrs, 0U);
                asura_slh_set_tree_index(tree_adrs, tree_offset + l);
                areion_pq_slh_compact_adrs(tweaks4[lane], tree_adrs);
            }
            areion_soem256x4(sk4, (const uint8_t (*)[64])keys4, (const uint8_t (*)[32])sk_adrs4);
            for (lane = 0U; lane < 4U; lane++) {
                uint32_t l = l_base + lane;
                if (l == idx) {
                    memcpy(&sig_out[sig_tree_off], sk4[lane], (size_t)n_bytes);
                }
                if (n_bytes == 16U) {
                    memcpy(&in4[lane][0], sk4[lane], 16U);
                } else {
                    memcpy(in4[lane], sk4[lane], 32U);
                }
            }
            areion_asura_encryptx4_rk(
                enc4, (const uint8_t (*)[32])in4,
                rk_pub, (const uint8_t (*)[16])tweaks4);

            for (lane = 0U; lane < 4U; lane++) {
                uint32_t l = l_base + lane;
                uint32_t h = 0U;
                uint32_t j = l;

                if (n_bytes == 16U) {
                    asura_xor16(node, enc4[lane], sk4[lane]);
                    memset(&node[16], 0, 16U);
                } else {
                    asura_xor32(node, enc4[lane], sk4[lane]);
                }

                if (j == (idx ^ 1U)) {
                    memcpy(&sig_out[auth_off], node, (size_t)n_bytes);
                }
                while (top > 0U && stack_h[top - 1U] == h) {
                    top--;
                    h++;
                    j >>= 1U;
                    asura_slh_set_tree_height(tree_adrs, h);
                    asura_slh_set_tree_index(tree_adrs, (i << (p->a - h)) + j);
                    areion_pq_slh_tree_hash(p, node, stack_node[top], node, pk_seed16, k_pub, tree_adrs);
                    if (h < p->a && j == ((idx >> h) ^ 1U)) {
                        memcpy(&sig_out[auth_off + (size_t)h * (size_t)n_bytes], node, (size_t)n_bytes);
                    }
                }
                memcpy(stack_node[top], node, 32U);
                stack_h[top] = h;
                top++;
            }
        }

        if (n_bytes == 16U) {
            memcpy(&roots128[16U * (size_t)i], stack_node[0], 16U);
        } else {
            memcpy(&roots256[32U * (size_t)i], stack_node[0], 32U);
        }
    }

    memcpy(forspk_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(forspk_adrs, ASURA_SLH_ADRS_FORS_ROOTS);
    asura_slh_set_key_pair_address(forspk_adrs, asura_slh_get_key_pair_address(adrs));
    memset(root_out, 0, 32U);
    if (n_bytes == 16U) {
        areion_pq_slh_tl128_core(root_out, k_pub, forspk_adrs, roots128, (size_t)p->k);
    } else {
        areion_pq_slh_tl256_core(root_out, k_pub, forspk_adrs, roots256, (size_t)p->k);
    }

    areion_pq_secure_wipe(keys4, sizeof(keys4));
    areion_pq_secure_wipe(stack_node, sizeof(stack_node));
    areion_pq_secure_wipe(stack_h, sizeof(stack_h));
    areion_pq_secure_wipe(indices, sizeof(indices));
    areion_pq_secure_wipe(sk4, sizeof(sk4));
    areion_pq_secure_wipe(in4, sizeof(in4));
    areion_pq_secure_wipe(enc4, sizeof(enc4));
    areion_pq_secure_wipe(tweaks4, sizeof(tweaks4));
    areion_pq_secure_wipe(node, sizeof(node));
    areion_pq_secure_wipe(roots256, sizeof(roots256));
    areion_pq_secure_wipe(roots128, sizeof(roots128));
}

static void asura_slh_fors_pk_from_sig(
    const areion_pq_slh_params_t *p, uint8_t out[32],
    const uint8_t *sig, const uint8_t *md,
    const uint8_t pk_seed16[16], const uint8_t rk_pub[13][32],
    const uint8_t k_pub[64], const uint8_t adrs[32]) {
    uint32_t indices[35];
    uint8_t roots256[35 * 32];
    uint8_t roots128[35 * 16];
    uint8_t tree_adrs[32], forspk_adrs[32], sk[32], node[32], auth_h[32];
    uint32_t i, h;

    areion_pq_slh_base2b(md, p->a, indices, p->k);
    memcpy(tree_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(tree_adrs, ASURA_SLH_ADRS_FORS_TREE);
    asura_slh_set_key_pair_address(tree_adrs, asura_slh_get_key_pair_address(adrs));

    for (i = 0U; i < p->k; i++) {
        uint32_t tree_offset = i << p->a;
        uint32_t idx = indices[i];
        size_t sig_tree_off = (size_t)i * (size_t)(p->a + 1U) * (size_t)p->n;
        size_t auth_off = sig_tree_off + (size_t)p->n;

        memset(sk, 0, sizeof(sk));
        memset(node, 0, sizeof(node));
        memcpy(sk, &sig[sig_tree_off], (size_t)p->n);
        asura_slh_set_tree_height(tree_adrs, 0U);
        asura_slh_set_tree_index(tree_adrs, tree_offset + idx);
        if (p->n == 16U) {
            asura_slh_f128_rk(node, pk_seed16, rk_pub, tree_adrs, sk);
        } else {
            asura_slh_f256_rk(node, rk_pub, tree_adrs, sk);
        }

        for (h = 0U; h < p->a; h++) {
            memset(auth_h, 0, sizeof(auth_h));
            memcpy(auth_h, &sig[auth_off + (size_t)h * (size_t)p->n], (size_t)p->n);
            asura_slh_set_tree_height(tree_adrs, h + 1U);
            asura_slh_set_tree_index(tree_adrs, (tree_offset + idx) >> (h + 1U));
            if (((idx >> h) & 1U) == 0U) {
                areion_pq_slh_tree_hash(p, node, node, auth_h, pk_seed16, k_pub, tree_adrs);
            } else {
                areion_pq_slh_tree_hash(p, node, auth_h, node, pk_seed16, k_pub, tree_adrs);
            }
        }
        if (p->n == 16U) {
            memcpy(&roots128[16U * (size_t)i], node, 16U);
        } else {
            memcpy(&roots256[32U * (size_t)i], node, 32U);
        }
    }

    memcpy(forspk_adrs, adrs, 32U);
    asura_slh_set_type_and_clear(forspk_adrs, ASURA_SLH_ADRS_FORS_ROOTS);
    asura_slh_set_key_pair_address(forspk_adrs, asura_slh_get_key_pair_address(adrs));
    memset(out, 0, 32U);
    if (p->n == 16U) {
        areion_pq_slh_tl128_core(out, k_pub, forspk_adrs, roots128, (size_t)p->k);
    } else {
        areion_pq_slh_tl256_core(out, k_pub, forspk_adrs, roots256, (size_t)p->k);
    }
}

static AREION_PQ_NOINLINE void asura_slh_keygen_core_body(
    const areion_pq_slh_params_t *p, const uint8_t *seed, uint8_t *pk, uint8_t *sk) {
    const uint8_t *sk_seed = &seed[0];
    const uint8_t *sk_prf = &seed[p->n];
    const uint8_t *pk_seed = &seed[2U * (size_t)p->n];
    uint8_t pk_seed16[16], pk_seed32[32], rk_pub[13][32];
    uint8_t k_pub[64], k_sk[64], adrs[32], root[32];

    memset(pk_seed16, 0, sizeof(pk_seed16));
    if (p->n == 16U) {
        memcpy(pk_seed16, pk_seed, 16U);
        asura_pad_key128(pk_seed32, pk_seed16);
        areion_pq_slh_expand_seed128_body(k_pub, k_sk, pk_seed, sk_seed);
    } else {
        memcpy(pk_seed32, pk_seed, 32U);
        areion_pq_slh_expand_seed256_body(k_pub, k_sk, pk_seed, sk_seed);
    }
    areion_asura_expand_key(rk_pub, pk_seed32);

    memset(adrs, 0, sizeof(adrs));
    asura_slh_set_layer_address(adrs, p->d - 1U);
    asura_slh_xmss_node(p, root, 0U, p->hp, pk_seed16, (const uint8_t (*)[32])rk_pub, k_pub, k_sk, adrs);

    memcpy(&pk[0], pk_seed, (size_t)p->n);
    memcpy(&pk[p->n], root, (size_t)p->n);

    memcpy(&sk[0], sk_seed, (size_t)p->n);
    memcpy(&sk[p->n], sk_prf, (size_t)p->n);
    memcpy(&sk[2U * (size_t)p->n], pk_seed, (size_t)p->n);
    memcpy(&sk[3U * (size_t)p->n], root, (size_t)p->n);

    areion_pq_secure_wipe(pk_seed16, sizeof(pk_seed16));
    areion_pq_secure_wipe(pk_seed32, sizeof(pk_seed32));
    areion_pq_secure_wipe(rk_pub, sizeof(rk_pub));
    areion_pq_secure_wipe(k_pub, sizeof(k_pub));
    areion_pq_secure_wipe(k_sk, sizeof(k_sk));
    areion_pq_secure_wipe(adrs, sizeof(adrs));
    areion_pq_secure_wipe(root, sizeof(root));
}

static void asura_slh_keygen_core(
    const areion_pq_slh_params_t *p, const uint8_t *seed, uint8_t *pk, uint8_t *sk) {
    asura_slh_keygen_core_body(p, seed, pk, sk);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE void asura_slh_sign_core_body(
    const areion_pq_slh_params_t *p, uint8_t *sig_out, const uint8_t *sk,
    const uint8_t *msg, size_t msg_len, const uint8_t *opt_rand) {
    const uint8_t *sk_seed = &sk[0];
    const uint8_t *sk_prf = &sk[p->n];
    const uint8_t *pk_seed = &sk[2U * (size_t)p->n];
    const uint8_t *pk_root = &sk[3U * (size_t)p->n];
    uint8_t pk_seed16[16], pk_seed32[32], opt_local[32], rk_pub[13][32];
    uint8_t k_pub[64], k_sk[64], digest[64], adrs[32], root[32];
    const uint8_t *md;
    uint64_t idx_tree;
    uint32_t idx_leaf, layer;
    size_t fors_bytes, xmss_bytes, ht_off;

    memset(pk_seed16, 0, sizeof(pk_seed16));
    if (p->n == 16U) {
        memcpy(pk_seed16, pk_seed, 16U);
        asura_pad_key128(pk_seed32, pk_seed16);
        areion_pq_slh_expand_seed128_body(k_pub, k_sk, pk_seed, sk_seed);
    } else {
        memcpy(pk_seed32, pk_seed, 32U);
        areion_pq_slh_expand_seed256_body(k_pub, k_sk, pk_seed, sk_seed);
    }
    areion_asura_expand_key(rk_pub, pk_seed32);

    memset(opt_local, 0, sizeof(opt_local));
    if (opt_rand != NULL) {
        memcpy(opt_local, opt_rand, (size_t)p->n);
    } else {
        memcpy(opt_local, pk_seed, (size_t)p->n);
    }

    areion_pq_slh_prf_msg(p, sk_prf, opt_local, msg, msg_len, &sig_out[0]);
    AREION_PQ_TIMECOP_UNPOISON(&sig_out[0], (size_t)p->n);
    areion_pq_slh_h_msg(p, &sig_out[0], pk_seed, pk_root, k_pub, msg, msg_len, digest);
    areion_pq_slh_split_digest(p, digest, &md, &idx_tree, &idx_leaf);

    memset(adrs, 0, sizeof(adrs));
    asura_slh_set_tree_address(adrs, idx_tree);
    asura_slh_set_type_and_clear(adrs, ASURA_SLH_ADRS_FORS_TREE);
    asura_slh_set_key_pair_address(adrs, idx_leaf);

    fors_bytes = (size_t)p->k * (size_t)(p->a + 1U) * (size_t)p->n;
    asura_slh_fors_sign(
        p, root, md, pk_seed16, (const uint8_t (*)[32])rk_pub,
        k_pub, k_sk, adrs, &sig_out[p->n]);
    AREION_PQ_TIMECOP_UNPOISON(root, 32U);

    xmss_bytes = (size_t)(p->wots_l + p->hp) * (size_t)p->n;
    ht_off = (size_t)p->n + fors_bytes;
    for (layer = 0U; layer < p->d; layer++) {
        asura_slh_set_layer_address(adrs, layer);
        asura_slh_set_tree_address(adrs, idx_tree);
        asura_slh_xmss_sign(
            p, root, root, idx_leaf, pk_seed16, (const uint8_t (*)[32])rk_pub,
            k_pub, k_sk, adrs, &sig_out[ht_off + (size_t)layer * xmss_bytes]);
        AREION_PQ_TIMECOP_UNPOISON(root, 32U);
        idx_leaf = (uint32_t)(idx_tree & ((UINT64_C(1) << p->hp) - 1U));
        idx_tree >>= p->hp;
    }

    areion_pq_secure_wipe(pk_seed16, sizeof(pk_seed16));
    areion_pq_secure_wipe(pk_seed32, sizeof(pk_seed32));
    areion_pq_secure_wipe(rk_pub, sizeof(rk_pub));
    areion_pq_secure_wipe(k_pub, sizeof(k_pub));
    areion_pq_secure_wipe(k_sk, sizeof(k_sk));
    areion_pq_secure_wipe(digest, sizeof(digest));
    areion_pq_secure_wipe(adrs, sizeof(adrs));
    areion_pq_secure_wipe(root, sizeof(root));
    areion_pq_secure_wipe(opt_local, sizeof(opt_local));
}

static void asura_slh_sign_core(
    const areion_pq_slh_params_t *p, uint8_t *sig_out, const uint8_t *sk,
    const uint8_t *msg, size_t msg_len, const uint8_t *opt_rand) {
    asura_slh_sign_core_body(p, sig_out, sk, msg, msg_len, opt_rand);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE int asura_slh_verify_core_body(
    const areion_pq_slh_params_t *p, const uint8_t *pk,
    const uint8_t *msg, size_t msg_len, const uint8_t *sig) {
    const uint8_t *pk_seed = &pk[0];
    const uint8_t *pk_root = &pk[p->n];
    uint8_t pk_seed16[16], pk_seed32[32], rk_pub[13][32];
    uint8_t k_pub[64], digest[64], adrs[32], node[32];
    const uint8_t *md;
    uint64_t idx_tree;
    uint32_t idx_leaf, layer;
    size_t fors_bytes, xmss_bytes, ht_off;
    int ok;

    memset(pk_seed16, 0, sizeof(pk_seed16));
    if (p->n == 16U) {
        memcpy(pk_seed16, pk_seed, 16U);
        asura_pad_key128(pk_seed32, pk_seed16);
        areion_pq_slh_expand_seed128_body(k_pub, NULL, pk_seed, NULL);
    } else {
        memcpy(pk_seed32, pk_seed, 32U);
        areion_pq_slh_expand_seed256_body(k_pub, NULL, pk_seed, NULL);
    }
    areion_asura_expand_key(rk_pub, pk_seed32);

    areion_pq_slh_h_msg(p, &sig[0], pk_seed, pk_root, k_pub, msg, msg_len, digest);
    areion_pq_slh_split_digest(p, digest, &md, &idx_tree, &idx_leaf);

    memset(adrs, 0, sizeof(adrs));
    asura_slh_set_tree_address(adrs, idx_tree);
    asura_slh_set_type_and_clear(adrs, ASURA_SLH_ADRS_FORS_TREE);
    asura_slh_set_key_pair_address(adrs, idx_leaf);

    fors_bytes = (size_t)p->k * (size_t)(p->a + 1U) * (size_t)p->n;
    asura_slh_fors_pk_from_sig(
        p, node, &sig[p->n], md, pk_seed16, (const uint8_t (*)[32])rk_pub, k_pub, adrs);

    xmss_bytes = (size_t)(p->wots_l + p->hp) * (size_t)p->n;
    ht_off = (size_t)p->n + fors_bytes;
    for (layer = 0U; layer < p->d; layer++) {
        asura_slh_set_layer_address(adrs, layer);
        asura_slh_set_tree_address(adrs, idx_tree);
        asura_slh_xmss_pk_from_sig(
            p, node, idx_leaf, &sig[ht_off + (size_t)layer * xmss_bytes],
            node, pk_seed16, (const uint8_t (*)[32])rk_pub, k_pub, adrs);
        idx_leaf = (uint32_t)(idx_tree & ((UINT64_C(1) << p->hp) - 1U));
        idx_tree >>= p->hp;
    }

    ok = areion_pq_ct_eq(node, pk_root, (size_t)p->n);
    areion_pq_secure_wipe(rk_pub, sizeof(rk_pub));
    areion_pq_secure_wipe(k_pub, sizeof(k_pub));
    return ok;
}

static int asura_slh_verify_core(
    const areion_pq_slh_params_t *p, const uint8_t *pk,
    const uint8_t *msg, size_t msg_len, const uint8_t *sig) {
    int ok = asura_slh_verify_core_body(p, pk, msg, msg_len, sig);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
    return ok;
}

void areion_pq_slhdsa_asura_keygen128f(
    uint8_t pk[AREION_PQ_SLHDSA_ASURA128_PK_SIZE],
    uint8_t sk[AREION_PQ_SLHDSA_ASURA128_SK_SIZE],
    const uint8_t seed[AREION_PQ_SLHDSA_ASURA128_SEED_SIZE]) {
    asura_slh_keygen_core(&asura_slh_params_128f, seed, pk, sk);
}

void areion_pq_slhdsa_asura_sign128f(
    uint8_t sig[AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE],
    const uint8_t sk[AREION_PQ_SLHDSA_ASURA128_SK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t opt_rand[16]) {
    asura_slh_sign_core(&asura_slh_params_128f, sig, sk, msg, msg_len, opt_rand);
}

int areion_pq_slhdsa_asura_verify128f(
    const uint8_t pk[AREION_PQ_SLHDSA_ASURA128_PK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE]) {
    return asura_slh_verify_core(&asura_slh_params_128f, pk, msg, msg_len, sig);
}

void areion_pq_slhdsa_asura_keygen128s(
    uint8_t pk[AREION_PQ_SLHDSA_ASURA128_PK_SIZE],
    uint8_t sk[AREION_PQ_SLHDSA_ASURA128_SK_SIZE],
    const uint8_t seed[AREION_PQ_SLHDSA_ASURA128_SEED_SIZE]) {
    asura_slh_keygen_core(&asura_slh_params_128s, seed, pk, sk);
}

void areion_pq_slhdsa_asura_sign128s(
    uint8_t sig[AREION_PQ_SLHDSA_ASURA128S_SIG_SIZE],
    const uint8_t sk[AREION_PQ_SLHDSA_ASURA128_SK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t opt_rand[16]) {
    asura_slh_sign_core(&asura_slh_params_128s, sig, sk, msg, msg_len, opt_rand);
}

int areion_pq_slhdsa_asura_verify128s(
    const uint8_t pk[AREION_PQ_SLHDSA_ASURA128_PK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[AREION_PQ_SLHDSA_ASURA128S_SIG_SIZE]) {
    return asura_slh_verify_core(&asura_slh_params_128s, pk, msg, msg_len, sig);
}

void areion_pq_slhdsa_asura_keygen256f(
    uint8_t pk[AREION_PQ_SLHDSA_ASURA256_PK_SIZE],
    uint8_t sk[AREION_PQ_SLHDSA_ASURA256_SK_SIZE],
    const uint8_t seed[AREION_PQ_SLHDSA_ASURA256_SEED_SIZE]) {
    asura_slh_keygen_core(&asura_slh_params_256f, seed, pk, sk);
}

void areion_pq_slhdsa_asura_sign256f(
    uint8_t sig[AREION_PQ_SLHDSA_ASURA256F_SIG_SIZE],
    const uint8_t sk[AREION_PQ_SLHDSA_ASURA256_SK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t opt_rand[32]) {
    asura_slh_sign_core(&asura_slh_params_256f, sig, sk, msg, msg_len, opt_rand);
}

int areion_pq_slhdsa_asura_verify256f(
    const uint8_t pk[AREION_PQ_SLHDSA_ASURA256_PK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[AREION_PQ_SLHDSA_ASURA256F_SIG_SIZE]) {
    return asura_slh_verify_core(&asura_slh_params_256f, pk, msg, msg_len, sig);
}

void areion_pq_slhdsa_asura_keygen256s(
    uint8_t pk[AREION_PQ_SLHDSA_ASURA256_PK_SIZE],
    uint8_t sk[AREION_PQ_SLHDSA_ASURA256_SK_SIZE],
    const uint8_t seed[AREION_PQ_SLHDSA_ASURA256_SEED_SIZE]) {
    asura_slh_keygen_core(&asura_slh_params_256s, seed, pk, sk);
}

void areion_pq_slhdsa_asura_sign256s(
    uint8_t sig[AREION_PQ_SLHDSA_ASURA256S_SIG_SIZE],
    const uint8_t sk[AREION_PQ_SLHDSA_ASURA256_SK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t opt_rand[32]) {
    asura_slh_sign_core(&asura_slh_params_256s, sig, sk, msg, msg_len, opt_rand);
}

int areion_pq_slhdsa_asura_verify256s(
    const uint8_t pk[AREION_PQ_SLHDSA_ASURA256_PK_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t sig[AREION_PQ_SLHDSA_ASURA256S_SIG_SIZE]) {
    return asura_slh_verify_core(&asura_slh_params_256s, pk, msg, msg_len, sig);
}

/* =========================================================================
 * 5. Track 3: Wide-Block ASURA-SIV AEAD & HPKE-ASURA
 * ========================================================================= */

static inline void asura_gf256_poly_mul2(uint64_t w[4]) {
    uint64_t top = w[3] >> 63U;
    w[3] = (w[3] << 1U) | (w[2] >> 63U);
    w[2] = (w[2] << 1U) | (w[1] >> 63U);
    w[1] = (w[1] << 1U) | (w[0] >> 63U);
    w[0] = (w[0] << 1U) ^ ((0ULL - top) & UINT64_C(0x425));
}

static inline void asura_gf256_poly_ensure_nonzero(uint64_t w[4]) {
    uint64_t z = w[0] | w[1] | w[2] | w[3];
    uint64_t is_zero = ((z | (0ULL - z)) >> 63U) ^ 1ULL;
    w[0] |= is_zero;
}

static void asura_siv_absorb(
    uint64_t acc[4], uint64_t delta[4], const uint8_t rk_mac[13][32],
    const uint8_t *data, size_t data_len,
    const uint8_t dom_full[8], const uint8_t dom_pad[8]) {
    uint8_t in4[4][32], mac4[4][32], tweaks4[4][16];
    uint8_t in_blk[32], mac_blk[32], tweak[16];
    uint64_t blk_idx = 0ULL;
    size_t off = 0U;
    unsigned int lane, k;

    if (data_len == 0U) {
        return;
    }

    while (off + 128U <= data_len) {
        for (lane = 0U; lane < 4U; lane++) {
            asura_gf256_poly_mul2(delta);
            for (k = 0U; k < 4U; k++) {
                uint64_t w = areion_pq_load_le64(&data[off + 32U * (size_t)lane + 8U * (size_t)k]) ^ delta[k];
                areion_pq_store_le64(&in4[lane][8U * (size_t)k], w);
            }
            areion_pq_store_le64(&tweaks4[lane][0], blk_idx + (uint64_t)lane);
            memcpy(&tweaks4[lane][8], dom_full, 8U);
        }
        areion_asura_encryptx4_rk(
            mac4, (const uint8_t (*)[32])in4, rk_mac, (const uint8_t (*)[16])tweaks4);
        for (lane = 0U; lane < 4U; lane++) {
            asura_gf256_poly_mul2(acc);
            for (k = 0U; k < 4U; k++) {
                acc[k] ^= areion_pq_load_le64(&mac4[lane][8U * (size_t)k]) ^
                          areion_pq_load_le64(&in4[lane][8U * (size_t)k]);
            }
        }
        blk_idx += 4ULL;
        off += 128U;
    }

    while (off < data_len) {
        const uint8_t *dom = dom_full;
        size_t rem = data_len - off;
        if (rem > 32U) {
            rem = 32U;
        }
        memset(in_blk, 0, sizeof(in_blk));
        if (data != NULL && rem > 0U) {
            memcpy(in_blk, &data[off], rem);
        }
        asura_gf256_poly_mul2(delta);
        if (rem < 32U) {
            in_blk[rem] = 0x80U;
            asura_gf256_poly_mul2(delta);
            dom = dom_pad;
        }
        for (k = 0U; k < 4U; k++) {
            uint64_t w = areion_pq_load_le64(&in_blk[8U * (size_t)k]) ^ delta[k];
            areion_pq_store_le64(&in_blk[8U * (size_t)k], w);
        }
        areion_pq_store_le64(&tweak[0], blk_idx);
        memcpy(&tweak[8], dom, 8U);
        areion_asura_encrypt_rk(mac_blk, in_blk, rk_mac, tweak);
        asura_gf256_poly_mul2(acc);
        for (k = 0U; k < 4U; k++) {
            acc[k] ^= areion_pq_load_le64(&mac_blk[8U * (size_t)k]) ^
                      areion_pq_load_le64(&in_blk[8U * (size_t)k]);
        }
        blk_idx++;
        off += rem;
    }

    areion_pq_secure_wipe(in4, sizeof(in4));
    areion_pq_secure_wipe(mac4, sizeof(mac4));
    areion_pq_secure_wipe(tweaks4, sizeof(tweaks4));
    areion_pq_secure_wipe(in_blk, sizeof(in_blk));
    areion_pq_secure_wipe(mac_blk, sizeof(mac_blk));
    areion_pq_secure_wipe(tweak, sizeof(tweak));
}

static void asura_siv_compute_tag(
    uint8_t tag[32], const uint8_t key[64], const uint8_t nonce[32],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *plaintext, size_t pt_len) {
    static const uint8_t init_tweaks4[4][16] = {
        { 'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'I', 'N', 'I', 'T', '-', '0', '0' },
        { 'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'I', 'N', 'I', 'T', '-', '0', '1' },
        { 'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'I', 'N', 'I', 'T', '-', '0', '2' },
        { 'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'I', 'N', 'I', 'T', '-', '0', '3' }
    };
    static const uint8_t dom_ad[8] = { 'A', 'S', 'U', 'R', 'A', '-', 'A', 'D' };
    static const uint8_t dom_ap[8] = { 'A', 'S', 'U', 'R', 'A', '-', 'A', 'P' };
    static const uint8_t dom_pt[8] = { 'A', 'S', 'U', 'R', 'A', '-', 'P', 'T' };
    static const uint8_t dom_pp[8] = { 'A', 'S', 'U', 'R', 'A', '-', 'P', 'P' };
    static const uint8_t tweak_len[16] = {
        'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'L', 'E', 'N', 'B', 'L', 'K', '5'
    };
    static const uint8_t tweak_fin[16] = {
        'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'F', 'I', 'N', 'A', 'L', '0', '6'
    };
    uint8_t rk_mac[13][32];
    uint8_t init_in4[4][32], init_out4[4][32];
    uint8_t len_in[32], len_mask[32], pre_tag[32];
    uint64_t acc[4], delta_ad[4], delta_pt[4], fin_mask[4];
    unsigned int lane, k;

    areion_asura_expand_key(rk_mac, &key[0]);
    for (lane = 0U; lane < 4U; lane++) {
        memcpy(init_in4[lane], nonce, 32U);
    }
    areion_asura_encryptx4_rk(
        init_out4, (const uint8_t (*)[32])init_in4,
        (const uint8_t (*)[32])rk_mac, init_tweaks4);
    for (lane = 0U; lane < 4U; lane++) {
        asura_xor32(init_out4[lane], init_out4[lane], nonce);
    }

    for (k = 0U; k < 4U; k++) {
        acc[k] = areion_pq_load_le64(&init_out4[0][8U * (size_t)k]);
        delta_ad[k] = areion_pq_load_le64(&init_out4[1][8U * (size_t)k]);
        delta_pt[k] = areion_pq_load_le64(&init_out4[2][8U * (size_t)k]);
        fin_mask[k] = areion_pq_load_le64(&init_out4[3][8U * (size_t)k]);
    }
    asura_gf256_poly_ensure_nonzero(delta_ad);
    asura_gf256_poly_ensure_nonzero(delta_pt);

    asura_siv_absorb(acc, delta_ad, (const uint8_t (*)[32])rk_mac, ad, ad_len, dom_ad, dom_ap);
    asura_siv_absorb(acc, delta_pt, (const uint8_t (*)[32])rk_mac, plaintext, pt_len, dom_pt, dom_pp);

    memset(len_in, 0, sizeof(len_in));
    areion_pq_store_le64(&len_in[0], (uint64_t)ad_len);
    areion_pq_store_le64(&len_in[8], (uint64_t)pt_len);
    areion_asura_encrypt_rk(len_mask, len_in, (const uint8_t (*)[32])rk_mac, tweak_len);
    asura_xor32(len_mask, len_mask, len_in);

    for (k = 0U; k < 4U; k++) {
        areion_pq_store_le64(&pre_tag[8U * (size_t)k], acc[k] ^ fin_mask[k]);
    }
    asura_xor32(pre_tag, pre_tag, len_mask);

    areion_asura_encrypt_rk(tag, pre_tag, (const uint8_t (*)[32])rk_mac, tweak_fin);
    asura_xor32(tag, tag, pre_tag);

    areion_pq_secure_wipe(rk_mac, sizeof(rk_mac));
    areion_pq_secure_wipe(init_in4, sizeof(init_in4));
    areion_pq_secure_wipe(init_out4, sizeof(init_out4));
    areion_pq_secure_wipe(acc, sizeof(acc));
    areion_pq_secure_wipe(delta_ad, sizeof(delta_ad));
    areion_pq_secure_wipe(delta_pt, sizeof(delta_pt));
    areion_pq_secure_wipe(fin_mask, sizeof(fin_mask));
    areion_pq_secure_wipe(len_in, sizeof(len_in));
    areion_pq_secure_wipe(len_mask, sizeof(len_mask));
    areion_pq_secure_wipe(pre_tag, sizeof(pre_tag));
}

static void asura_siv_crypt_payload(
    uint8_t *dst, const uint8_t *src, size_t len,
    const uint8_t k_enc[32], const uint8_t nonce[32],
    const uint8_t tag[32], int is_decrypt) {
    static const uint8_t tweak_st1[16] = {
        'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'K', 'D', 'F', '-', 'S', 'T', '1'
    };
    static const uint8_t tweak_tail3[16] = {
        'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'T', 'A', 'I', 'L', 'K', 'S', '3'
    };
    static const uint8_t sub_tweaks4[4][16] = {
        { 'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'S', 'U', 'B', 'K', 'E', 'Y', '0' },
        { 'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'S', 'U', 'B', 'T', 'W', 'K', '1' },
        { 'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'X', 'E', 'X', 'M', 'S', 'K', '2' },
        { 'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'T', 'A', 'I', 'L', 'K', 'S', '3' }
    };
    uint8_t f_tag[32], m_seed[32], tail_keyst[32];
    uint8_t sub_in4[4][32], sub4[4][32], rtk_msg[13][32];
    uint8_t l_masks4[4][32], in4[4][32], out4[4][32];
    uint8_t l_mask[32], in_blk[32], out_blk[32];
    uint64_t l_poly[4];
    size_t off, i;
    unsigned int lane, k;

    areion_asura_encrypt_otf(f_tag, tag, k_enc, tweak_st1);
    asura_xor32(m_seed, f_tag, tag);
    asura_xor32(m_seed, m_seed, nonce);

    if (len < 32U) {
        areion_asura_encrypt_otf(tail_keyst, m_seed, k_enc, tweak_tail3);
        asura_xor32(tail_keyst, tail_keyst, m_seed);
        for (i = 0U; i < len; i++) {
            dst[i] = (uint8_t)(src[i] ^ tail_keyst[i]);
        }
        areion_pq_secure_wipe(f_tag, sizeof(f_tag));
        areion_pq_secure_wipe(m_seed, sizeof(m_seed));
        areion_pq_secure_wipe(tail_keyst, sizeof(tail_keyst));
        return;
    }

    for (lane = 0U; lane < 4U; lane++) {
        memcpy(sub_in4[lane], m_seed, 32U);
    }
    areion_asura_encryptx4_otf(sub4, (const uint8_t (*)[32])sub_in4, k_enc, sub_tweaks4);
    for (lane = 0U; lane < 4U; lane++) {
        asura_xor32(sub4[lane], sub4[lane], m_seed);
    }

    for (k = 0U; k < 4U; k++) {
        l_poly[k] = areion_pq_load_le64(&sub4[2][8U * (size_t)k]);
    }
    asura_gf256_poly_ensure_nonzero(l_poly);
    memcpy(tail_keyst, sub4[3], 32U);
    areion_asura_expand_tweakey(rtk_msg, sub4[0], sub4[1]);

    off = 0U;
    while (off + 128U <= len) {
        for (lane = 0U; lane < 4U; lane++) {
            asura_gf256_poly_mul2(l_poly);
            for (k = 0U; k < 4U; k++) {
                areion_pq_store_le64(&l_masks4[lane][8U * (size_t)k], l_poly[k]);
            }
            asura_xor32(in4[lane], &src[off + 32U * (size_t)lane], l_masks4[lane]);
        }
        if (!is_decrypt) {
            areion_asura_encryptx4(out4, (const uint8_t (*)[32])in4, (const uint8_t (*)[32])rtk_msg);
        } else {
            areion_asura_decryptx4(out4, (const uint8_t (*)[32])in4, (const uint8_t (*)[32])rtk_msg);
        }
        for (lane = 0U; lane < 4U; lane++) {
            asura_xor32(&dst[off + 32U * (size_t)lane], out4[lane], l_masks4[lane]);
        }
        off += 128U;
    }

    while (off + 32U <= len) {
        asura_gf256_poly_mul2(l_poly);
        for (k = 0U; k < 4U; k++) {
            areion_pq_store_le64(&l_mask[8U * (size_t)k], l_poly[k]);
        }
        asura_xor32(in_blk, &src[off], l_mask);
        if (!is_decrypt) {
            areion_asura_encrypt(out_blk, in_blk, (const uint8_t (*)[32])rtk_msg);
        } else {
            areion_asura_decrypt(out_blk, in_blk, (const uint8_t (*)[32])rtk_msg);
        }
        asura_xor32(&dst[off], out_blk, l_mask);
        off += 32U;
    }

    if (off < len) {
        size_t rem = len - off;
        for (i = 0U; i < rem; i++) {
            dst[off + i] = (uint8_t)(src[off + i] ^ tail_keyst[i]);
        }
    }

    areion_pq_secure_wipe(f_tag, sizeof(f_tag));
    areion_pq_secure_wipe(m_seed, sizeof(m_seed));
    areion_pq_secure_wipe(tail_keyst, sizeof(tail_keyst));
    areion_pq_secure_wipe(sub_in4, sizeof(sub_in4));
    areion_pq_secure_wipe(sub4, sizeof(sub4));
    areion_pq_secure_wipe(rtk_msg, sizeof(rtk_msg));
    areion_pq_secure_wipe(l_masks4, sizeof(l_masks4));
    areion_pq_secure_wipe(in4, sizeof(in4));
    areion_pq_secure_wipe(out4, sizeof(out4));
    areion_pq_secure_wipe(l_mask, sizeof(l_mask));
    areion_pq_secure_wipe(in_blk, sizeof(in_blk));
    areion_pq_secure_wipe(out_blk, sizeof(out_blk));
    areion_pq_secure_wipe(l_poly, sizeof(l_poly));
}

static AREION_PQ_NOINLINE void asura_siv_encrypt_body(
    uint8_t *ciphertext, uint8_t tag[32],
    const uint8_t key[64], const uint8_t nonce[32],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *plaintext, size_t pt_len) {
    uint8_t tag_local[32];

    asura_siv_compute_tag(tag_local, key, nonce, ad, ad_len, plaintext, pt_len);
    if (pt_len > 0U) {
        asura_siv_crypt_payload(ciphertext, plaintext, pt_len, &key[32], nonce, tag_local, 0);
    }
    memcpy(tag, tag_local, 32U);
    areion_pq_secure_wipe(tag_local, sizeof(tag_local));
}

void areion_pq_asura_siv_encrypt(
    uint8_t *ciphertext, uint8_t tag[32],
    const uint8_t key[64], const uint8_t nonce[32],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *plaintext, size_t pt_len) {
    asura_siv_encrypt_body(ciphertext, tag, key, nonce, ad, ad_len, plaintext, pt_len);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE int asura_siv_decrypt_body(
    uint8_t *plaintext,
    const uint8_t key[64], const uint8_t nonce[32],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[32]) {
    uint8_t tag_in[32], expected_tag[32];
    int ok;

    memcpy(tag_in, tag, 32U);
    if (ct_len > 0U) {
        asura_siv_crypt_payload(plaintext, ciphertext, ct_len, &key[32], nonce, tag_in, 1);
    }
    asura_siv_compute_tag(expected_tag, key, nonce, ad, ad_len, (ct_len > 0U) ? plaintext : NULL, ct_len);
    ok = areion_pq_ct_eq(expected_tag, tag_in, 32U);
    AREION_PQ_TIMECOP_UNPOISON(&ok, sizeof(ok));
    if (!ok && plaintext != NULL && ct_len > 0U) {
        areion_pq_zeroize(plaintext, ct_len);
    }

    areion_pq_secure_wipe(tag_in, sizeof(tag_in));
    areion_pq_secure_wipe(expected_tag, sizeof(expected_tag));
    return ok;
}

int areion_pq_asura_siv_decrypt(
    uint8_t *plaintext,
    const uint8_t key[64], const uint8_t nonce[32],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[32]) {
    int ok = asura_siv_decrypt_body(plaintext, key, nonce, ad, ad_len, ciphertext, ct_len, tag);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
    return ok;
}

static AREION_PQ_NOINLINE void asura_hpke_derive_keys_body(
    uint8_t dem_key[64], uint8_t base_nonce[32],
    const uint8_t shared_secret[32],
    const uint8_t *info, size_t info_len) {
    uint8_t buf[96];
    areion_pq_kdf_expand_body(buf, sizeof(buf), shared_secret, 32U, info, info_len);
    memcpy(dem_key, &buf[0], 64U);
    memcpy(base_nonce, &buf[64], 32U);
    areion_pq_secure_wipe(buf, sizeof(buf));
}

void areion_pq_hpke_asura_derive_keys(
    uint8_t dem_key[64], uint8_t base_nonce[32],
    const uint8_t shared_secret[32],
    const uint8_t *info, size_t info_len) {
    asura_hpke_derive_keys_body(dem_key, base_nonce, shared_secret, info, info_len);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE void asura_hpke_seal_det_body(
    uint8_t *ciphertext, uint8_t tag[32],
    const uint8_t shared_secret[32],
    const uint8_t *info, size_t info_len,
    uint64_t seq,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *plaintext, size_t pt_len) {
    uint8_t dem_key[64], nonce[32];
    uint64_t w0;

    asura_hpke_derive_keys_body(dem_key, nonce, shared_secret, info, info_len);
    w0 = areion_pq_load_le64(&nonce[0]) ^ seq;
    areion_pq_store_le64(&nonce[0], w0);
    asura_siv_encrypt_body(ciphertext, tag, dem_key, nonce, ad, ad_len, plaintext, pt_len);

    areion_pq_secure_wipe(dem_key, sizeof(dem_key));
    areion_pq_secure_wipe(nonce, sizeof(nonce));
}

void areion_pq_hpke_asura_seal_det(
    uint8_t *ciphertext, uint8_t tag[32],
    const uint8_t shared_secret[32],
    const uint8_t *info, size_t info_len,
    uint64_t seq,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *plaintext, size_t pt_len) {
    asura_hpke_seal_det_body(ciphertext, tag, shared_secret, info, info_len, seq, ad, ad_len, plaintext, pt_len);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
}

static AREION_PQ_NOINLINE int asura_hpke_open_det_body(
    uint8_t *plaintext,
    const uint8_t shared_secret[32],
    const uint8_t *info, size_t info_len,
    uint64_t seq,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[32]) {
    uint8_t dem_key[64], nonce[32];
    uint64_t w0;
    int ok;

    asura_hpke_derive_keys_body(dem_key, nonce, shared_secret, info, info_len);
    w0 = areion_pq_load_le64(&nonce[0]) ^ seq;
    areion_pq_store_le64(&nonce[0], w0);
    ok = asura_siv_decrypt_body(plaintext, dem_key, nonce, ad, ad_len, ciphertext, ct_len, tag);

    areion_pq_secure_wipe(dem_key, sizeof(dem_key));
    areion_pq_secure_wipe(nonce, sizeof(nonce));
    return ok;
}

int areion_pq_hpke_asura_open_det(
    uint8_t *plaintext,
    const uint8_t shared_secret[32],
    const uint8_t *info, size_t info_len,
    uint64_t seq,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[32]) {
    int ok = asura_hpke_open_det_body(plaintext, shared_secret, info, info_len, seq, ad, ad_len, ciphertext, ct_len, tag);
    areion_pq_wipe_software_stack();
    areion_pq_clobber_scratch_gprs();
    return ok;
}
