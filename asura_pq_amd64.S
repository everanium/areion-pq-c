/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 */

#if defined(__x86_64__) || defined(_M_X64)
#include "asm_abi.h"

.text

/* =========================================================================
 * ASURA-256 Witness Extraction (352-byte witness + 32-byte ciphertext)
 * Stackless ($0 frame on both SysV and _WIN64):
 * - SysV x86-64: 11 volatile XMM registers (%xmm0..%xmm9, %xmm15), 16 table loads.
 * - _WIN64 / MASM: 6 volatile XMM registers (%xmm0..%xmm5), zero XMM saves.
 * ========================================================================= */

AREION_FUNC_START(areion_pq_extract_witness_asura256_aesni)
#if !defined(_WIN64)
    movdqu 0(%rdx), %xmm0
    movdqu 16(%rdx), %xmm1
    movdqu 0(%rcx), %xmm2
    movdqu 16(%rcx), %xmm3
    movdqu 0(%r8), %xmm4
    movdqu AREION_SYM(asuraConsts)(%rip), %xmm5
    movdqu 64+AREION_SYM(asuraConsts)(%rip), %xmm6
    movdqu AREION_SYM(asuraGFConsts)(%rip), %xmm7
    pxor %xmm15, %xmm15

    /* Step 0 (sub-rounds 0 & 1) */
    movdqu AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesdec %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    movdqu %xmm0, 0(%rsi)
    movdqu %xmm1, 16(%rsi)
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3

    movdqu 16+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesenc %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3
    pshufb %xmm6, %xmm0
    pshufb %xmm6, %xmm1
    movdqa %xmm0, %xmm8
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm8
    movdqa %xmm8, %xmm1
    movdqu %xmm0, 32(%rsi)
    movdqu %xmm1, 48(%rsi)

    /* Step 1 (sub-rounds 2 & 3) */
    movdqu 32+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesdec %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    movdqu %xmm0, 64(%rsi)
    movdqu %xmm1, 80(%rsi)
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3

    movdqu 48+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesenc %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3
    pshufb %xmm6, %xmm0
    pshufb %xmm6, %xmm1
    movdqa %xmm0, %xmm8
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm8
    movdqa %xmm8, %xmm1
    movdqu %xmm0, 96(%rsi)
    movdqu %xmm1, 112(%rsi)

    /* Step 2 (sub-rounds 4 & 5) */
    movdqu 64+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesdec %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    movdqu %xmm0, 128(%rsi)
    movdqu %xmm1, 144(%rsi)
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3

    movdqu 80+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesenc %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3
    pshufb %xmm6, %xmm0
    pshufb %xmm6, %xmm1
    movdqa %xmm0, %xmm8
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm8
    movdqa %xmm8, %xmm1
    movdqu %xmm0, 160(%rsi)
    movdqu %xmm1, 176(%rsi)

    /* Step 3 (sub-rounds 6 & 7) */
    movdqu 96+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesdec %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    movdqu %xmm0, 192(%rsi)
    movdqu %xmm1, 208(%rsi)
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3

    movdqu 112+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesenc %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3
    pshufb %xmm6, %xmm0
    pshufb %xmm6, %xmm1
    movdqa %xmm0, %xmm8
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm8
    movdqa %xmm8, %xmm1
    movdqu %xmm0, 224(%rsi)
    movdqu %xmm1, 240(%rsi)

    /* Step 4 (sub-rounds 8 & 9) */
    movdqu 128+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesdec %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    movdqu %xmm0, 256(%rsi)
    movdqu %xmm1, 272(%rsi)
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3

    movdqu 144+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesenc %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3
    pshufb %xmm6, %xmm0
    pshufb %xmm6, %xmm1
    movdqa %xmm0, %xmm8
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm8
    movdqa %xmm8, %xmm1
    movdqu %xmm0, 288(%rsi)
    movdqu %xmm1, 304(%rsi)

    /* Step 5 (sub-rounds 10 & 11 — final step, no post-permutation) */
    movdqu 160+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesdec %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    movdqu %xmm0, 320(%rsi)
    movdqu %xmm1, 336(%rsi)
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3

    movdqu 176+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    aesenc %xmm15, %xmm0
    aesdec %xmm15, %xmm1
    aesenc %xmm15, %xmm4
    movdqa %xmm2, %xmm8
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm8, %xmm3
    movdqa %xmm15, %xmm8
    movdqa %xmm15, %xmm9
    pcmpgtb %xmm2, %xmm8
    pcmpgtb %xmm3, %xmm9
    pand %xmm7, %xmm8
    pand %xmm7, %xmm9
    paddb %xmm2, %xmm2
    paddb %xmm3, %xmm3
    pxor %xmm8, %xmm2
    pxor %xmm9, %xmm3
    pshufb %xmm5, %xmm2
    pshufb %xmm5, %xmm3

    /* Final ciphertext whitening (sub-round 12) */
    movdqu 192+AREION_SYM(asuraRoundConstants)(%rip), %xmm8
    pxor %xmm2, %xmm8
    pxor %xmm4, %xmm8
    movdqa %xmm3, %xmm9
    pxor %xmm4, %xmm9
    pxor %xmm8, %xmm0
    pxor %xmm9, %xmm1
    movdqu %xmm0, 0(%rdi)
    movdqu %xmm1, 16(%rdi)

    pxor %xmm0, %xmm0
    pxor %xmm1, %xmm1
    pxor %xmm2, %xmm2
    pxor %xmm3, %xmm3
    pxor %xmm4, %xmm4
    pxor %xmm5, %xmm5
    pxor %xmm6, %xmm6
    pxor %xmm7, %xmm7
    pxor %xmm8, %xmm8
    pxor %xmm9, %xmm9
    pxor %xmm15, %xmm15
    xorq %rdi, %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    xorq %rcx, %rcx
    xorq %r8, %r8
    ret
#else
    movq %rcx, %rax
    movq %rdx, %r10
    movq %r8, %rdx
    movq %r9, %rcx
    movq 40(%rsp), %r11
    movdqu 0(%rdx), %xmm0
    movdqu 16(%rdx), %xmm1
    movdqu 0(%rcx), %xmm2
    movdqu 16(%rcx), %xmm3
    movdqu 0(%r11), %xmm4

    /* Step 0 (sub-rounds 0 & 1) */
    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesdec %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    movdqu %xmm0, 0(%r10)
    movdqu %xmm1, 16(%r10)

    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 16+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1
    movdqa %xmm0, %xmm5
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm5
    movdqa %xmm5, %xmm1
    movdqu %xmm0, 32(%r10)
    movdqu %xmm1, 48(%r10)

    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    /* Step 1 (sub-rounds 2 & 3) */
    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 32+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesdec %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    movdqu %xmm0, 64(%r10)
    movdqu %xmm1, 80(%r10)

    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 48+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1
    movdqa %xmm0, %xmm5
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm5
    movdqa %xmm5, %xmm1
    movdqu %xmm0, 96(%r10)
    movdqu %xmm1, 112(%r10)

    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    /* Step 2 (sub-rounds 4 & 5) */
    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 64+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesdec %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    movdqu %xmm0, 128(%r10)
    movdqu %xmm1, 144(%r10)

    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 80+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1
    movdqa %xmm0, %xmm5
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm5
    movdqa %xmm5, %xmm1
    movdqu %xmm0, 160(%r10)
    movdqu %xmm1, 176(%r10)

    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    /* Step 3 (sub-rounds 6 & 7) */
    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 96+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesdec %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    movdqu %xmm0, 192(%r10)
    movdqu %xmm1, 208(%r10)

    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 112+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1
    movdqa %xmm0, %xmm5
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm5
    movdqa %xmm5, %xmm1
    movdqu %xmm0, 224(%r10)
    movdqu %xmm1, 240(%r10)

    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    /* Step 4 (sub-rounds 8 & 9) */
    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 128+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesdec %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    movdqu %xmm0, 256(%r10)
    movdqu %xmm1, 272(%r10)

    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 144+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0
    pshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1
    movdqa %xmm0, %xmm5
    punpcklqdq %xmm1, %xmm0
    punpckhqdq %xmm1, %xmm5
    movdqa %xmm5, %xmm1
    movdqu %xmm0, 288(%r10)
    movdqu %xmm1, 304(%r10)

    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    /* Step 5 (sub-rounds 10 & 11 — final step, no post-permutation) */
    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 160+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesdec %xmm5, %xmm0
    aesdec %xmm5, %xmm1
    movdqu %xmm0, 320(%r10)
    movdqu %xmm1, 336(%r10)

    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 176+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    pxor %xmm5, %xmm5
    aesenc %xmm5, %xmm0
    aesdec %xmm5, %xmm1

    /* Advance tweakey 11 -> 12 and whiten ciphertext */
    aesenc %xmm5, %xmm4
    movdqa %xmm2, %xmm5
    pblendw $0xcc, %xmm3, %xmm2
    pblendw $0xcc, %xmm5, %xmm3
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm2
    pshufb AREION_SYM(asuraConsts)(%rip), %xmm3
    pxor %xmm5, %xmm5
    pcmpgtb %xmm2, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm2, %xmm2
    pxor %xmm5, %xmm2
    pxor %xmm5, %xmm5
    pcmpgtb %xmm3, %xmm5
    pand AREION_SYM(asuraGFConsts)(%rip), %xmm5
    paddb %xmm3, %xmm3
    pxor %xmm5, %xmm3

    pxor %xmm2, %xmm0
    pxor %xmm4, %xmm0
    pxor 192+AREION_SYM(asuraRoundConstants)(%rip), %xmm0
    pxor %xmm3, %xmm1
    pxor %xmm4, %xmm1
    movdqu %xmm0, 0(%rax)
    movdqu %xmm1, 16(%rax)

    pxor %xmm0, %xmm0
    pxor %xmm1, %xmm1
    pxor %xmm2, %xmm2
    pxor %xmm3, %xmm3
    pxor %xmm4, %xmm4
    pxor %xmm5, %xmm5
    xorq %r9, %r9
    xorq %rax, %rax
    xorq %rcx, %rcx
    xorq %rdx, %rdx
    xorq %r8, %r8
    xorq %r10, %r10
    xorq %r11, %r11
    ret
#endif
AREION_FUNC_END(areion_pq_extract_witness_asura256_aesni)

AREION_FUNC_START(areion_pq_extract_witness_asura256_vex)
#if !defined(_WIN64)
    vmovdqu 0(%rdx), %xmm0
    vmovdqu 16(%rdx), %xmm1
    vmovdqu 0(%rcx), %xmm2
    vmovdqu 16(%rcx), %xmm3
    vmovdqu 0(%r8), %xmm4
    vmovdqu AREION_SYM(asuraConsts)(%rip), %xmm5
    vmovdqu 64+AREION_SYM(asuraConsts)(%rip), %xmm6
    vmovdqu AREION_SYM(asuraGFConsts)(%rip), %xmm7
    vpxor %xmm15, %xmm15, %xmm15

    /* Step 0 (sub-rounds 0 & 1) */
    vpxor AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesdec %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vmovdqu %xmm0, 0(%rsi)
    vmovdqu %xmm1, 16(%rsi)
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3

    vpxor 16+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesenc %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3
    vpshufb %xmm6, %xmm0, %xmm8
    vpshufb %xmm6, %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm8, %xmm0
    vpunpckhqdq %xmm1, %xmm8, %xmm1
    vmovdqu %xmm0, 32(%rsi)
    vmovdqu %xmm1, 48(%rsi)

    /* Step 1 (sub-rounds 2 & 3) */
    vpxor 32+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesdec %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vmovdqu %xmm0, 64(%rsi)
    vmovdqu %xmm1, 80(%rsi)
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3

    vpxor 48+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesenc %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3
    vpshufb %xmm6, %xmm0, %xmm8
    vpshufb %xmm6, %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm8, %xmm0
    vpunpckhqdq %xmm1, %xmm8, %xmm1
    vmovdqu %xmm0, 96(%rsi)
    vmovdqu %xmm1, 112(%rsi)

    /* Step 2 (sub-rounds 4 & 5) */
    vpxor 64+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesdec %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vmovdqu %xmm0, 128(%rsi)
    vmovdqu %xmm1, 144(%rsi)
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3

    vpxor 80+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesenc %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3
    vpshufb %xmm6, %xmm0, %xmm8
    vpshufb %xmm6, %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm8, %xmm0
    vpunpckhqdq %xmm1, %xmm8, %xmm1
    vmovdqu %xmm0, 160(%rsi)
    vmovdqu %xmm1, 176(%rsi)

    /* Step 3 (sub-rounds 6 & 7) */
    vpxor 96+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesdec %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vmovdqu %xmm0, 192(%rsi)
    vmovdqu %xmm1, 208(%rsi)
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3

    vpxor 112+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesenc %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3
    vpshufb %xmm6, %xmm0, %xmm8
    vpshufb %xmm6, %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm8, %xmm0
    vpunpckhqdq %xmm1, %xmm8, %xmm1
    vmovdqu %xmm0, 224(%rsi)
    vmovdqu %xmm1, 240(%rsi)

    /* Step 4 (sub-rounds 8 & 9) */
    vpxor 128+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesdec %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vmovdqu %xmm0, 256(%rsi)
    vmovdqu %xmm1, 272(%rsi)
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3

    vpxor 144+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesenc %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3
    vpshufb %xmm6, %xmm0, %xmm8
    vpshufb %xmm6, %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm8, %xmm0
    vpunpckhqdq %xmm1, %xmm8, %xmm1
    vmovdqu %xmm0, 288(%rsi)
    vmovdqu %xmm1, 304(%rsi)

    /* Step 5 (sub-rounds 10 & 11 — final step, no post-permutation) */
    vpxor 160+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesdec %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vmovdqu %xmm0, 320(%rsi)
    vmovdqu %xmm1, 336(%rsi)
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3

    vpxor 176+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vaesenc %xmm15, %xmm0, %xmm0
    vaesdec %xmm15, %xmm1, %xmm1
    vaesenc %xmm15, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm8
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb %xmm5, %xmm8, %xmm2
    vpshufb %xmm5, %xmm3, %xmm3
    vpcmpgtb %xmm2, %xmm15, %xmm8
    vpcmpgtb %xmm3, %xmm15, %xmm9
    vpand %xmm7, %xmm8, %xmm8
    vpand %xmm7, %xmm9, %xmm9
    vpaddb %xmm2, %xmm2, %xmm2
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm8, %xmm2, %xmm2
    vpxor %xmm9, %xmm3, %xmm3

    /* Final ciphertext whitening (sub-round 12) */
    vpxor 192+AREION_SYM(asuraRoundConstants)(%rip), %xmm2, %xmm8
    vpxor %xmm4, %xmm8, %xmm8
    vpxor %xmm4, %xmm3, %xmm9
    vpxor %xmm8, %xmm0, %xmm0
    vpxor %xmm9, %xmm1, %xmm1
    vmovdqu %xmm0, 0(%rdi)
    vmovdqu %xmm1, 16(%rdi)

    vpxor %xmm0, %xmm0, %xmm0
    vpxor %xmm1, %xmm1, %xmm1
    vpxor %xmm2, %xmm2, %xmm2
    vpxor %xmm3, %xmm3, %xmm3
    vpxor %xmm4, %xmm4, %xmm4
    vpxor %xmm5, %xmm5, %xmm5
    vpxor %xmm6, %xmm6, %xmm6
    vpxor %xmm7, %xmm7, %xmm7
    vpxor %xmm8, %xmm8, %xmm8
    vpxor %xmm9, %xmm9, %xmm9
    vpxor %xmm15, %xmm15, %xmm15
    xorq %rdi, %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    xorq %rcx, %rcx
    xorq %r8, %r8
    ret
#else
    movq %rcx, %rax
    movq %rdx, %r10
    movq %r8, %rdx
    movq %r9, %rcx
    movq 40(%rsp), %r11
    vmovdqu 0(%rdx), %xmm0
    vmovdqu 16(%rdx), %xmm1
    vmovdqu 0(%rcx), %xmm2
    vmovdqu 16(%rcx), %xmm3
    vmovdqu 0(%r11), %xmm4

    /* Step 0 (sub-rounds 0 & 1) */
    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesdec %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vmovdqu %xmm0, 0(%r10)
    vmovdqu %xmm1, 16(%r10)

    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 16+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0, %xmm5
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm5, %xmm0
    vpunpckhqdq %xmm1, %xmm5, %xmm1
    vmovdqu %xmm0, 32(%r10)
    vmovdqu %xmm1, 48(%r10)

    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    /* Step 1 (sub-rounds 2 & 3) */
    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 32+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesdec %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vmovdqu %xmm0, 64(%r10)
    vmovdqu %xmm1, 80(%r10)

    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 48+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0, %xmm5
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm5, %xmm0
    vpunpckhqdq %xmm1, %xmm5, %xmm1
    vmovdqu %xmm0, 96(%r10)
    vmovdqu %xmm1, 112(%r10)

    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    /* Step 2 (sub-rounds 4 & 5) */
    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 64+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesdec %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vmovdqu %xmm0, 128(%r10)
    vmovdqu %xmm1, 144(%r10)

    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 80+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0, %xmm5
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm5, %xmm0
    vpunpckhqdq %xmm1, %xmm5, %xmm1
    vmovdqu %xmm0, 160(%r10)
    vmovdqu %xmm1, 176(%r10)

    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    /* Step 3 (sub-rounds 6 & 7) */
    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 96+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesdec %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vmovdqu %xmm0, 192(%r10)
    vmovdqu %xmm1, 208(%r10)

    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 112+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0, %xmm5
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm5, %xmm0
    vpunpckhqdq %xmm1, %xmm5, %xmm1
    vmovdqu %xmm0, 224(%r10)
    vmovdqu %xmm1, 240(%r10)

    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    /* Step 4 (sub-rounds 8 & 9) */
    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 128+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesdec %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vmovdqu %xmm0, 256(%r10)
    vmovdqu %xmm1, 272(%r10)

    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 144+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm0, %xmm5
    vpshufb 64+AREION_SYM(asuraConsts)(%rip), %xmm1, %xmm1
    vpunpcklqdq %xmm1, %xmm5, %xmm0
    vpunpckhqdq %xmm1, %xmm5, %xmm1
    vmovdqu %xmm0, 288(%r10)
    vmovdqu %xmm1, 304(%r10)

    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    /* Step 5 (sub-rounds 10 & 11 — final step, no post-permutation) */
    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 160+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesdec %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1
    vmovdqu %xmm0, 320(%r10)
    vmovdqu %xmm1, 336(%r10)

    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 176+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vpxor %xmm5, %xmm5, %xmm5
    vaesenc %xmm5, %xmm0, %xmm0
    vaesdec %xmm5, %xmm1, %xmm1

    /* Advance tweakey 11 -> 12 and whiten ciphertext */
    vaesenc %xmm5, %xmm4, %xmm4
    vpblendw $0xcc, %xmm3, %xmm2, %xmm5
    vpblendw $0xcc, %xmm2, %xmm3, %xmm3
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm5, %xmm2
    vpshufb AREION_SYM(asuraConsts)(%rip), %xmm3, %xmm3
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm2, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm2, %xmm2, %xmm2
    vpxor %xmm5, %xmm2, %xmm2
    vpxor %xmm5, %xmm5, %xmm5
    vpcmpgtb %xmm3, %xmm5, %xmm5
    vpand AREION_SYM(asuraGFConsts)(%rip), %xmm5, %xmm5
    vpaddb %xmm3, %xmm3, %xmm3
    vpxor %xmm5, %xmm3, %xmm3

    vpxor %xmm2, %xmm0, %xmm0
    vpxor %xmm4, %xmm0, %xmm0
    vpxor 192+AREION_SYM(asuraRoundConstants)(%rip), %xmm0, %xmm0
    vpxor %xmm3, %xmm1, %xmm1
    vpxor %xmm4, %xmm1, %xmm1
    vmovdqu %xmm0, 0(%rax)
    vmovdqu %xmm1, 16(%rax)

    vpxor %xmm0, %xmm0, %xmm0
    vpxor %xmm1, %xmm1, %xmm1
    vpxor %xmm2, %xmm2, %xmm2
    vpxor %xmm3, %xmm3, %xmm3
    vpxor %xmm4, %xmm4, %xmm4
    vpxor %xmm5, %xmm5, %xmm5
    xorq %r9, %r9
    xorq %rax, %rax
    xorq %rcx, %rcx
    xorq %rdx, %rdx
    xorq %r8, %r8
    xorq %r10, %r10
    xorq %r11, %r11
    ret
#endif
AREION_FUNC_END(areion_pq_extract_witness_asura256_vex)

#endif /* __x86_64__ || _M_X64 */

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
