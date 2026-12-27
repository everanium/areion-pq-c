; Copyright (c) 2026 Andrey Kuvshinov
; SPDX-License-Identifier: Apache-2.0 OR MIT

    AREA |.text|, CODE, READONLY, ALIGN=4
    IMPORT asuraRoundConstants
    IMPORT asuraConsts
    IMPORT asuraGFConsts

    EXPORT areion_pq_extract_witness_asura256_arm64
areion_pq_extract_witness_asura256_arm64 PROC
    hint #34 ; bti c
    ld1 {v0.16b, v1.16b}, [x2]
    ld1 {v2.16b, v3.16b}, [x3]
    ld1 {v4.16b}, [x4]
    eor v5.16b, v5.16b, v5.16b
    adrp x9, asuraConsts
    add x9, x9, asuraConsts
    add x9, x9, #128
    ld1 {v16.16b, v17.16b}, [x9]
    adrp x10, asuraGFConsts
    add x10, x10, asuraGFConsts
    ld1 {v6.16b}, [x10]
    adrp x9, asuraRoundConstants
    add x9, x9, asuraRoundConstants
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
    ENDP

    END
