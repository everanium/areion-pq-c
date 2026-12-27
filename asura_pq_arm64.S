/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 */

#if defined(__aarch64__) || defined(_M_ARM64)
#include "asm_abi.h"

#if !defined(__APPLE__)
.arch armv8-a+crypto
#endif
.text

/* =========================================================================
 * ASURA-256 Witness Extraction (352-byte witness + 32-byte ciphertext)
 * Stackless ($0 frame), using ONLY v0..v7, v16..v20 and volatile GPRs.
 * ========================================================================= */

AREION_FUNC_START(areion_pq_extract_witness_asura256_arm64)
    ld1 {v0.16b, v1.16b}, [x2]
    ld1 {v2.16b, v3.16b}, [x3]
    ld1 {v4.16b}, [x4]
    eor v5.16b, v5.16b, v5.16b
    AREION_ARM64_ADR(x9, asuraConsts)
    add x9, x9, #128
    ld1 {v16.16b, v17.16b}, [x9]
    AREION_ARM64_ADR(x10, asuraGFConsts)
    ld1 {v6.16b}, [x10]
    AREION_ARM64_ADR(x9, asuraRoundConstants)

    /* Step 0 (sub-rounds 0 & 1) */
    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aesd v0.16b, v18.16b
    aesimc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aese v0.16b, v18.16b
    aesmc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    uzp1 v20.16b, v0.16b, v1.16b
    uzp2 v1.16b, v0.16b, v1.16b
    mov v0.16b, v20.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    /* Step 1 (sub-rounds 2 & 3) */
    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aesd v0.16b, v18.16b
    aesimc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aese v0.16b, v18.16b
    aesmc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    uzp1 v20.16b, v0.16b, v1.16b
    uzp2 v1.16b, v0.16b, v1.16b
    mov v0.16b, v20.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    /* Step 2 (sub-rounds 4 & 5) */
    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aesd v0.16b, v18.16b
    aesimc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aese v0.16b, v18.16b
    aesmc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    uzp1 v20.16b, v0.16b, v1.16b
    uzp2 v1.16b, v0.16b, v1.16b
    mov v0.16b, v20.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    /* Step 3 (sub-rounds 6 & 7) */
    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aesd v0.16b, v18.16b
    aesimc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aese v0.16b, v18.16b
    aesmc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    uzp1 v20.16b, v0.16b, v1.16b
    uzp2 v1.16b, v0.16b, v1.16b
    mov v0.16b, v20.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    /* Step 4 (sub-rounds 8 & 9) */
    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aesd v0.16b, v18.16b
    aesimc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aese v0.16b, v18.16b
    aesmc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    uzp1 v20.16b, v0.16b, v1.16b
    uzp2 v1.16b, v0.16b, v1.16b
    mov v0.16b, v20.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    /* Step 5 (sub-rounds 10 & 11 — final step, no post-permutation) */
    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aesd v0.16b, v18.16b
    aesimc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b
    st1 {v0.16b, v1.16b}, [x1], #32

    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    ld1 {v7.16b}, [x9], #16
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    aese v0.16b, v18.16b
    aesmc v0.16b, v0.16b
    aesd v1.16b, v19.16b
    aesimc v1.16b, v1.16b

    /* Advance tweakey 11 -> 12 and whiten ciphertext */
    aese v4.16b, v5.16b
    aesmc v4.16b, v4.16b
    tbl v18.16b, {v2.16b, v3.16b}, v16.16b
    tbl v19.16b, {v2.16b, v3.16b}, v17.16b
    sshr v20.16b, v18.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v2.16b, v18.16b, #1
    eor v2.16b, v2.16b, v20.16b
    sshr v20.16b, v19.16b, #7
    and v20.16b, v20.16b, v6.16b
    shl v3.16b, v19.16b, #1
    eor v3.16b, v3.16b, v20.16b

    ld1 {v7.16b}, [x9]
    eor v18.16b, v2.16b, v4.16b
    eor v18.16b, v18.16b, v7.16b
    eor v19.16b, v3.16b, v4.16b
    eor v0.16b, v0.16b, v18.16b
    eor v1.16b, v1.16b, v19.16b
    st1 {v0.16b, v1.16b}, [x0]

    eor v0.16b, v0.16b, v0.16b
    eor v1.16b, v1.16b, v1.16b
    eor v2.16b, v2.16b, v2.16b
    eor v3.16b, v3.16b, v3.16b
    eor v4.16b, v4.16b, v4.16b
    eor v5.16b, v5.16b, v5.16b
    eor v6.16b, v6.16b, v6.16b
    eor v7.16b, v7.16b, v7.16b
    eor v16.16b, v16.16b, v16.16b
    eor v17.16b, v17.16b, v17.16b
    eor v18.16b, v18.16b, v18.16b
    eor v19.16b, v19.16b, v19.16b
    eor v20.16b, v20.16b, v20.16b
    mov x0, xzr
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x9, xzr
    mov x10, xzr
    ret
AREION_FUNC_END(areion_pq_extract_witness_asura256_arm64)

#endif /* __aarch64__ || _M_ARM64 */

#if defined(__ELF__)
#if defined(__x86_64__)
.pushsection .note.gnu.property, "a"
.p2align 3
.long 4
.long 16
.long 5
.asciz "GNU"
.long 0xc0000002
.long 4
.long 3
.long 0
.popsection
#elif defined(__aarch64__)
.pushsection .note.gnu.property, "a"
.p2align 3
.long 4
.long 16
.long 5
.asciz "GNU"
.long 0xc0000000
.long 4
.long 3
.long 0
.popsection
#endif
.section .note.GNU-stack,"",%progbits
#endif
