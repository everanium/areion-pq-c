; Copyright (c) 2026 Andrey Kuvshinov
; SPDX-License-Identifier: Apache-2.0 OR MIT

EXTERN asuraRoundConstants:BYTE
EXTERN asuraConsts:BYTE
EXTERN asuraGFConsts:BYTE

.code

PUBLIC areion_pq_extract_witness_asura256_aesni
ALIGN 16
areion_pq_extract_witness_asura256_aesni PROC
    db 0F3h, 00Fh, 01Eh, 0FAh ; endbr64
    mov rax, rcx
    mov r10, rdx
    mov rdx, r8
    mov rcx, r9
    mov r11, QWORD PTR [rsp + 40]
    movdqu xmm0, XMMWORD PTR [rdx]
    movdqu xmm1, XMMWORD PTR [rdx + 16]
    movdqu xmm2, XMMWORD PTR [rcx]
    movdqu xmm3, XMMWORD PTR [rcx + 16]
    movdqu xmm4, XMMWORD PTR [r11]
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesdec xmm0, xmm5
    aesdec xmm1, xmm5
    movdqu XMMWORD PTR [r10], xmm0
    movdqu XMMWORD PTR [r10 + 16], xmm1
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 16]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesenc xmm0, xmm5
    aesdec xmm1, xmm5
    pshufb xmm0, XMMWORD PTR [asuraConsts + 64]
    pshufb xmm1, XMMWORD PTR [asuraConsts + 64]
    movdqa xmm5, xmm0
    punpcklqdq xmm0, xmm1
    punpckhqdq xmm5, xmm1
    movdqa xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 32], xmm0
    movdqu XMMWORD PTR [r10 + 48], xmm1
    pxor xmm5, xmm5
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 32]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesdec xmm0, xmm5
    aesdec xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 64], xmm0
    movdqu XMMWORD PTR [r10 + 80], xmm1
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 48]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesenc xmm0, xmm5
    aesdec xmm1, xmm5
    pshufb xmm0, XMMWORD PTR [asuraConsts + 64]
    pshufb xmm1, XMMWORD PTR [asuraConsts + 64]
    movdqa xmm5, xmm0
    punpcklqdq xmm0, xmm1
    punpckhqdq xmm5, xmm1
    movdqa xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 96], xmm0
    movdqu XMMWORD PTR [r10 + 112], xmm1
    pxor xmm5, xmm5
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 64]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesdec xmm0, xmm5
    aesdec xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 128], xmm0
    movdqu XMMWORD PTR [r10 + 144], xmm1
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 80]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesenc xmm0, xmm5
    aesdec xmm1, xmm5
    pshufb xmm0, XMMWORD PTR [asuraConsts + 64]
    pshufb xmm1, XMMWORD PTR [asuraConsts + 64]
    movdqa xmm5, xmm0
    punpcklqdq xmm0, xmm1
    punpckhqdq xmm5, xmm1
    movdqa xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 160], xmm0
    movdqu XMMWORD PTR [r10 + 176], xmm1
    pxor xmm5, xmm5
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 96]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesdec xmm0, xmm5
    aesdec xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 192], xmm0
    movdqu XMMWORD PTR [r10 + 208], xmm1
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 112]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesenc xmm0, xmm5
    aesdec xmm1, xmm5
    pshufb xmm0, XMMWORD PTR [asuraConsts + 64]
    pshufb xmm1, XMMWORD PTR [asuraConsts + 64]
    movdqa xmm5, xmm0
    punpcklqdq xmm0, xmm1
    punpckhqdq xmm5, xmm1
    movdqa xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 224], xmm0
    movdqu XMMWORD PTR [r10 + 240], xmm1
    pxor xmm5, xmm5
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 128]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesdec xmm0, xmm5
    aesdec xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 256], xmm0
    movdqu XMMWORD PTR [r10 + 272], xmm1
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 144]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesenc xmm0, xmm5
    aesdec xmm1, xmm5
    pshufb xmm0, XMMWORD PTR [asuraConsts + 64]
    pshufb xmm1, XMMWORD PTR [asuraConsts + 64]
    movdqa xmm5, xmm0
    punpcklqdq xmm0, xmm1
    punpckhqdq xmm5, xmm1
    movdqa xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 288], xmm0
    movdqu XMMWORD PTR [r10 + 304], xmm1
    pxor xmm5, xmm5
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 160]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesdec xmm0, xmm5
    aesdec xmm1, xmm5
    movdqu XMMWORD PTR [r10 + 320], xmm0
    movdqu XMMWORD PTR [r10 + 336], xmm1
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 176]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    pxor xmm5, xmm5
    aesenc xmm0, xmm5
    aesdec xmm1, xmm5
    aesenc xmm4, xmm5
    movdqa xmm5, xmm2
    pblendw xmm2, xmm3, 204
    pblendw xmm3, xmm5, 204
    pshufb xmm2, XMMWORD PTR [asuraConsts]
    pshufb xmm3, XMMWORD PTR [asuraConsts]
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm2
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm2, xmm2
    pxor xmm2, xmm5
    pxor xmm5, xmm5
    pcmpgtb xmm5, xmm3
    pand xmm5, XMMWORD PTR [asuraGFConsts]
    paddb xmm3, xmm3
    pxor xmm3, xmm5
    pxor xmm0, xmm2
    pxor xmm0, xmm4
    pxor xmm0, XMMWORD PTR [asuraRoundConstants + 192]
    pxor xmm1, xmm3
    pxor xmm1, xmm4
    movdqu XMMWORD PTR [rax], xmm0
    movdqu XMMWORD PTR [rax + 16], xmm1
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm4, xmm4
    pxor xmm5, xmm5
    xor r9, r9
    xor rax, rax
    xor rcx, rcx
    xor rdx, rdx
    xor r8, r8
    xor r10, r10
    xor r11, r11
    ret
areion_pq_extract_witness_asura256_aesni ENDP

PUBLIC areion_pq_extract_witness_asura256_vex
ALIGN 16
areion_pq_extract_witness_asura256_vex PROC
    db 0F3h, 00Fh, 01Eh, 0FAh ; endbr64
    mov rax, rcx
    mov r10, rdx
    mov rdx, r8
    mov rcx, r9
    mov r11, QWORD PTR [rsp + 40]
    vmovdqu xmm0, XMMWORD PTR [rdx]
    vmovdqu xmm1, XMMWORD PTR [rdx + 16]
    vmovdqu xmm2, XMMWORD PTR [rcx]
    vmovdqu xmm3, XMMWORD PTR [rcx + 16]
    vmovdqu xmm4, XMMWORD PTR [r11]
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesdec xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vmovdqu XMMWORD PTR [r10], xmm0
    vmovdqu XMMWORD PTR [r10 + 16], xmm1
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 16]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vpshufb xmm5, xmm0, XMMWORD PTR [asuraConsts + 64]
    vpshufb xmm1, xmm1, XMMWORD PTR [asuraConsts + 64]
    vpunpcklqdq xmm0, xmm5, xmm1
    vpunpckhqdq xmm1, xmm5, xmm1
    vmovdqu XMMWORD PTR [r10 + 32], xmm0
    vmovdqu XMMWORD PTR [r10 + 48], xmm1
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 32]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesdec xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vmovdqu XMMWORD PTR [r10 + 64], xmm0
    vmovdqu XMMWORD PTR [r10 + 80], xmm1
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 48]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vpshufb xmm5, xmm0, XMMWORD PTR [asuraConsts + 64]
    vpshufb xmm1, xmm1, XMMWORD PTR [asuraConsts + 64]
    vpunpcklqdq xmm0, xmm5, xmm1
    vpunpckhqdq xmm1, xmm5, xmm1
    vmovdqu XMMWORD PTR [r10 + 96], xmm0
    vmovdqu XMMWORD PTR [r10 + 112], xmm1
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 64]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesdec xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vmovdqu XMMWORD PTR [r10 + 128], xmm0
    vmovdqu XMMWORD PTR [r10 + 144], xmm1
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 80]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vpshufb xmm5, xmm0, XMMWORD PTR [asuraConsts + 64]
    vpshufb xmm1, xmm1, XMMWORD PTR [asuraConsts + 64]
    vpunpcklqdq xmm0, xmm5, xmm1
    vpunpckhqdq xmm1, xmm5, xmm1
    vmovdqu XMMWORD PTR [r10 + 160], xmm0
    vmovdqu XMMWORD PTR [r10 + 176], xmm1
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 96]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesdec xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vmovdqu XMMWORD PTR [r10 + 192], xmm0
    vmovdqu XMMWORD PTR [r10 + 208], xmm1
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 112]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vpshufb xmm5, xmm0, XMMWORD PTR [asuraConsts + 64]
    vpshufb xmm1, xmm1, XMMWORD PTR [asuraConsts + 64]
    vpunpcklqdq xmm0, xmm5, xmm1
    vpunpckhqdq xmm1, xmm5, xmm1
    vmovdqu XMMWORD PTR [r10 + 224], xmm0
    vmovdqu XMMWORD PTR [r10 + 240], xmm1
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 128]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesdec xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vmovdqu XMMWORD PTR [r10 + 256], xmm0
    vmovdqu XMMWORD PTR [r10 + 272], xmm1
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 144]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vpshufb xmm5, xmm0, XMMWORD PTR [asuraConsts + 64]
    vpshufb xmm1, xmm1, XMMWORD PTR [asuraConsts + 64]
    vpunpcklqdq xmm0, xmm5, xmm1
    vpunpckhqdq xmm1, xmm5, xmm1
    vmovdqu XMMWORD PTR [r10 + 288], xmm0
    vmovdqu XMMWORD PTR [r10 + 304], xmm1
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 160]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesdec xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vmovdqu XMMWORD PTR [r10 + 320], xmm0
    vmovdqu XMMWORD PTR [r10 + 336], xmm1
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 176]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vpxor xmm5, xmm5, xmm5
    vaesenc xmm0, xmm0, xmm5
    vaesdec xmm1, xmm1, xmm5
    vaesenc xmm4, xmm4, xmm5
    vpblendw xmm5, xmm2, xmm3, 204
    vpblendw xmm3, xmm3, xmm2, 204
    vpshufb xmm2, xmm5, XMMWORD PTR [asuraConsts]
    vpshufb xmm3, xmm3, XMMWORD PTR [asuraConsts]
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm2
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm2, xmm2, xmm2
    vpxor xmm2, xmm2, xmm5
    vpxor xmm5, xmm5, xmm5
    vpcmpgtb xmm5, xmm5, xmm3
    vpand xmm5, xmm5, XMMWORD PTR [asuraGFConsts]
    vpaddb xmm3, xmm3, xmm3
    vpxor xmm3, xmm3, xmm5
    vpxor xmm0, xmm0, xmm2
    vpxor xmm0, xmm0, xmm4
    vpxor xmm0, xmm0, XMMWORD PTR [asuraRoundConstants + 192]
    vpxor xmm1, xmm1, xmm3
    vpxor xmm1, xmm1, xmm4
    vmovdqu XMMWORD PTR [rax], xmm0
    vmovdqu XMMWORD PTR [rax + 16], xmm1
    vpxor xmm0, xmm0, xmm0
    vpxor xmm1, xmm1, xmm1
    vpxor xmm2, xmm2, xmm2
    vpxor xmm3, xmm3, xmm3
    vpxor xmm4, xmm4, xmm4
    vpxor xmm5, xmm5, xmm5
    xor r9, r9
    xor rax, rax
    xor rcx, rcx
    xor rdx, rdx
    xor r8, r8
    xor r10, r10
    xor r11, r11
    ret
areion_pq_extract_witness_asura256_vex ENDP

END
