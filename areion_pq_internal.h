/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 */

#ifndef AREION_PQ_INTERNAL_H
#define AREION_PQ_INTERNAL_H

#include "areion_pq.h"
#include <string.h>

#ifndef __has_attribute
#define __has_attribute(x) 0
#endif

#ifndef __has_feature
#define __has_feature(x) 0
#endif

#if __has_feature(memory_sanitizer)
#include <sanitizer/msan_interface.h>
#define AREION_PQ_MSAN_UNPOISON(p, n) __msan_unpoison((p), (n))
#else
#define AREION_PQ_MSAN_UNPOISON(p, n) ((void)(p), (void)(n))
#endif

#if defined(AREION_PQ_TIMECOP)
#include <valgrind/memcheck.h>
#define AREION_PQ_TIMECOP_UNPOISON(p, n) ((void)VALGRIND_MAKE_MEM_DEFINED((p), (n)))
#else
#define AREION_PQ_TIMECOP_UNPOISON(p, n) ((void)(p), (void)(n))
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#ifndef InterlockedCompareExchange
#define InterlockedCompareExchange _InterlockedCompareExchange
#endif
#define AREION_PQ_ALIGN64 __declspec(align(64))
#define AREION_PQ_AINLINE __forceinline
#define AREION_PQ_NOINLINE __declspec(noinline)
#define AREION_PQ_NO_STACK_PROTECTOR __declspec(safebuffers)
#define AREION_PQ_INTERNAL
#elif defined(__clang__)
#define AREION_PQ_ALIGN64 __attribute__((aligned(64)))
#define AREION_PQ_AINLINE inline __attribute__((always_inline))
#if __has_attribute(noipa)
#define AREION_PQ_NOINLINE __attribute__((noinline, noipa))
#else
#define AREION_PQ_NOINLINE __attribute__((noinline))
#endif
#if __has_attribute(no_stack_protector)
#define AREION_PQ_NO_STACK_PROTECTOR __attribute__((no_stack_protector))
#else
#define AREION_PQ_NO_STACK_PROTECTOR
#endif
#if defined(__ELF__)
#define AREION_PQ_INTERNAL __attribute__((visibility("hidden")))
#else
#define AREION_PQ_INTERNAL
#endif
#elif defined(__GNUC__)
#define AREION_PQ_ALIGN64 __attribute__((aligned(64)))
#define AREION_PQ_AINLINE inline __attribute__((always_inline))
#if __GNUC__ >= 8
#define AREION_PQ_NOINLINE __attribute__((noinline, noipa))
#else
#define AREION_PQ_NOINLINE __attribute__((noinline, noclone))
#endif
#if __has_attribute(no_stack_protector) || (__GNUC__ >= 11)
#define AREION_PQ_NO_STACK_PROTECTOR __attribute__((no_stack_protector))
#elif __GNUC__ >= 8
#define AREION_PQ_NO_STACK_PROTECTOR __attribute__((optimize("no-stack-protector")))
#else
#define AREION_PQ_NO_STACK_PROTECTOR
#endif
#if defined(__ELF__)
#define AREION_PQ_INTERNAL __attribute__((visibility("hidden")))
#else
#define AREION_PQ_INTERNAL
#endif
#else
#define AREION_PQ_ALIGN64
#define AREION_PQ_AINLINE inline
#define AREION_PQ_NOINLINE
#define AREION_PQ_NO_STACK_PROTECTOR
#define AREION_PQ_INTERNAL
#endif

/* Prevents interprocedural argument promotion of const pointer parameters. */
#if defined(__GNUC__) || defined(__clang__)
#define AREION_PQ_OPAQUE_PTR(p) __asm__ __volatile__("" : : "r"(p) : "memory")
#else
#define AREION_PQ_OPAQUE_PTR(p) ((void)(p))
#endif

/* Compiler memory barrier to prevent dead-store elimination and reordering. */
static inline void areion_pq_compiler_barrier(void) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : : "memory");
#elif defined(_MSC_VER)
    _ReadWriteBarrier();
#endif
}

/* DSE-resistant buffer zeroization. */
static inline void areion_pq_secure_wipe(void *ptr, size_t len) {
#if defined(__GNUC__) || defined(__clang__)
    memset(ptr, 0, len);
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#else
    {
        volatile uint8_t *p = (volatile uint8_t *)ptr;
        size_t i;
        for (i = 0; i < len; i++) {
            p[i] = 0;
        }
    }
#if defined(_MSC_VER)
    _ReadWriteBarrier();
#endif
#endif
}

#ifndef AREION_PQ_IS_LITTLE_ENDIAN
#if (defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)) || \
    defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86) || \
    defined(__aarch64__) || defined(_M_ARM64) || defined(__ARMEL__) || defined(__riscv)
#define AREION_PQ_IS_LITTLE_ENDIAN 1
#else
#define AREION_PQ_IS_LITTLE_ENDIAN 0
#endif
#endif

static inline uint32_t areion_pq_load_le32(const uint8_t *p) {
#if AREION_PQ_IS_LITTLE_ENDIAN
    uint32_t v;
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(&v, p, sizeof(v));
#else
    memcpy(&v, p, sizeof(v));
#endif
    return v;
#else
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
#endif
}

static inline void areion_pq_store_le32(uint8_t *p, uint32_t v) {
#if AREION_PQ_IS_LITTLE_ENDIAN
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(p, &v, sizeof(v));
#else
    memcpy(p, &v, sizeof(v));
#endif
#else
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8U);
    p[2] = (uint8_t)(v >> 16U);
    p[3] = (uint8_t)(v >> 24U);
#endif
}

static inline uint64_t areion_pq_load_le64(const uint8_t *p) {
#if AREION_PQ_IS_LITTLE_ENDIAN
    uint64_t v;
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(&v, p, sizeof(v));
#else
    memcpy(&v, p, sizeof(v));
#endif
    return v;
#else
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8U) |
           ((uint64_t)p[2] << 16U) |
           ((uint64_t)p[3] << 24U) |
           ((uint64_t)p[4] << 32U) |
           ((uint64_t)p[5] << 40U) |
           ((uint64_t)p[6] << 48U) |
           ((uint64_t)p[7] << 56U);
#endif
}

/* Constant-time byte array equality check (returns 1 if equal, 0 otherwise). */
static inline int areion_pq_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint64_t diff = 0ULL;
    size_t i = 0U;
    for (; i + 8U <= len; i += 8U) {
        diff |= areion_pq_load_le64(&a[i]) ^ areion_pq_load_le64(&b[i]);
    }
    for (; i < len; i++) {
        diff |= (uint64_t)(a[i] ^ b[i]);
    }
    return (int)(1ULL & (~(diff | (0ULL - diff)) >> 63U));
}

static inline void areion_pq_store_le64(uint8_t *p, uint64_t v) {
#if AREION_PQ_IS_LITTLE_ENDIAN
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(p, &v, sizeof(v));
#else
    memcpy(p, &v, sizeof(v));
#endif
#else
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8U);
    p[2] = (uint8_t)(v >> 16U);
    p[3] = (uint8_t)(v >> 24U);
    p[4] = (uint8_t)(v >> 32U);
    p[5] = (uint8_t)(v >> 40U);
    p[6] = (uint8_t)(v >> 48U);
    p[7] = (uint8_t)(v >> 56U);
#endif
}

static inline uint32_t areion_pq_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U) |
           ((uint32_t)p[3]);
}

static inline void areion_pq_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24U);
    p[1] = (uint8_t)(v >> 16U);
    p[2] = (uint8_t)(v >> 8U);
    p[3] = (uint8_t)(v);
}

static inline uint64_t areion_pq_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56U) |
           ((uint64_t)p[1] << 48U) |
           ((uint64_t)p[2] << 40U) |
           ((uint64_t)p[3] << 32U) |
           ((uint64_t)p[4] << 24U) |
           ((uint64_t)p[5] << 16U) |
           ((uint64_t)p[6] << 8U) |
           ((uint64_t)p[7]);
}

static inline void areion_pq_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56U);
    p[1] = (uint8_t)(v >> 48U);
    p[2] = (uint8_t)(v >> 40U);
    p[3] = (uint8_t)(v >> 32U);
    p[4] = (uint8_t)(v >> 24U);
    p[5] = (uint8_t)(v >> 16U);
    p[6] = (uint8_t)(v >> 8U);
    p[7] = (uint8_t)(v);
}

/* =========================================================================
 * Internal Constants (constants.c)
 * ========================================================================= */

extern AREION_PQ_ALIGN64 const uint8_t areion_pq_rc_p1[15][16] AREION_PQ_INTERNAL;
extern AREION_PQ_ALIGN64 const uint8_t areion_pq_rc_p2[15][16] AREION_PQ_INTERNAL;
extern const uint8_t areion_pq_aes_sbox[256] AREION_PQ_INTERNAL;

/* =========================================================================
 * CPU Detection (cpu.c, cpu_amd64.c, cpu_arm64.c, cpu_other.c)
 * ========================================================================= */

AREION_PQ_INTERNAL areion_pq_tier_t areion_pq_detect_hardware_tier(void);
AREION_PQ_INTERNAL bool areion_pq_check_tier_supported(areion_pq_tier_t tier);
AREION_PQ_INTERNAL bool areion_pq_detect_pclmul(void);
AREION_PQ_INTERNAL bool areion_pq_detect_vpclmul(void);
AREION_PQ_INTERNAL bool areion_pq_detect_pmull(void);

#if defined(_MSC_VER)
extern volatile long areion_pq_g_active_tier;
extern volatile long areion_pq_g_has_pclmul;
extern volatile long areion_pq_g_has_vpclmul;
extern volatile long areion_pq_g_has_pmull;
extern volatile long areion_pq_g_has_vex;
extern volatile long areion_pq_g_has_avx512;
#elif defined(__GNUC__) || defined(__clang__)
extern int areion_pq_g_active_tier AREION_PQ_INTERNAL;
extern int areion_pq_g_has_pclmul AREION_PQ_INTERNAL;
extern int areion_pq_g_has_vpclmul AREION_PQ_INTERNAL;
extern int areion_pq_g_has_pmull AREION_PQ_INTERNAL;
extern int areion_pq_g_has_vex AREION_PQ_INTERNAL;
extern int areion_pq_g_has_avx512 AREION_PQ_INTERNAL;
#else
extern volatile int areion_pq_g_active_tier;
extern volatile int areion_pq_g_has_pclmul;
extern volatile int areion_pq_g_has_vpclmul;
extern volatile int areion_pq_g_has_pmull;
extern volatile int areion_pq_g_has_vex;
extern volatile int areion_pq_g_has_avx512;
#endif

static inline areion_pq_tier_t areion_pq_active_tier(void) {
#if defined(_MSC_VER)
    return (areion_pq_tier_t)InterlockedCompareExchange((volatile long *)&areion_pq_g_active_tier, 0, 0);
#elif defined(__GNUC__) || defined(__clang__)
    return (areion_pq_tier_t)__atomic_load_n(&areion_pq_g_active_tier, __ATOMIC_ACQUIRE);
#else
    return areion_pq_tier_code();
#endif
}

static inline bool areion_pq_has_pclmul(void) {
#if defined(_MSC_VER)
    return InterlockedCompareExchange((volatile long *)&areion_pq_g_has_pclmul, 0, 0) != 0;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&areion_pq_g_has_pclmul, __ATOMIC_ACQUIRE) != 0;
#else
    return areion_pq_detect_pclmul();
#endif
}

static inline bool areion_pq_has_vpclmul(void) {
#if defined(_MSC_VER)
    return InterlockedCompareExchange((volatile long *)&areion_pq_g_has_vpclmul, 0, 0) != 0;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&areion_pq_g_has_vpclmul, __ATOMIC_ACQUIRE) != 0;
#else
    return areion_pq_detect_vpclmul();
#endif
}

static inline bool areion_pq_has_pmull(void) {
#if defined(_MSC_VER)
    return InterlockedCompareExchange((volatile long *)&areion_pq_g_has_pmull, 0, 0) != 0;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&areion_pq_g_has_pmull, __ATOMIC_ACQUIRE) != 0;
#else
    return areion_pq_detect_pmull();
#endif
}

static AREION_PQ_AINLINE bool areion_pq_has_vex(void) {
#if defined(_MSC_VER)
    return InterlockedCompareExchange((volatile long *)&areion_pq_g_has_vex, 0, 0) != 0;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&areion_pq_g_has_vex, __ATOMIC_ACQUIRE) != 0;
#else
    return areion_pq_tier_supported(AREION_PQ_TIER_VEX);
#endif
}

static AREION_PQ_AINLINE bool areion_pq_has_avx512(void) {
#if defined(_MSC_VER)
    return InterlockedCompareExchange((volatile long *)&areion_pq_g_has_avx512, 0, 0) != 0;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&areion_pq_g_has_avx512, __ATOMIC_ACQUIRE) != 0;
#else
    return areion_pq_tier_supported(AREION_PQ_TIER_AVX512);
#endif
}

/* =========================================================================
 * Scratch Register & Zeroization Helpers
 * ========================================================================= */

#if !defined(AREION_PQ_FORCE_PORTABLE) && !defined(AREION_FORCE_PORTABLE) && \
    (defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64))
extern void areion_pq_clobber_scratch_gprs_asm(void) AREION_PQ_INTERNAL;
extern void areion_pq_dump_simd_regs(uint64_t *dst, int has_avx512) AREION_PQ_INTERNAL;
extern void areion_pq_dirty_simd_reg_for_test(uint64_t masked) AREION_PQ_INTERNAL;

static AREION_PQ_AINLINE void areion_pq_clobber_scratch_gprs(void) {
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64))
    if (areion_pq_has_avx512()) {
        __asm__ __volatile__(
            "vpxor %%xmm0, %%xmm0, %%xmm0\n\t"
            "vpxor %%xmm1, %%xmm1, %%xmm1\n\t"
            "vpxor %%xmm2, %%xmm2, %%xmm2\n\t"
            "vpxor %%xmm3, %%xmm3, %%xmm3\n\t"
            "vpxor %%xmm4, %%xmm4, %%xmm4\n\t"
            "vpxor %%xmm5, %%xmm5, %%xmm5\n\t"
#if !defined(_WIN32) && !defined(__CYGWIN__)
            "vpxor %%xmm6, %%xmm6, %%xmm6\n\t"
            "vpxor %%xmm7, %%xmm7, %%xmm7\n\t"
            "vpxor %%xmm8, %%xmm8, %%xmm8\n\t"
            "vpxor %%xmm9, %%xmm9, %%xmm9\n\t"
            "vpxor %%xmm10, %%xmm10, %%xmm10\n\t"
            "vpxor %%xmm11, %%xmm11, %%xmm11\n\t"
            "vpxor %%xmm12, %%xmm12, %%xmm12\n\t"
            "vpxor %%xmm13, %%xmm13, %%xmm13\n\t"
            "vpxor %%xmm14, %%xmm14, %%xmm14\n\t"
            "vpxor %%xmm15, %%xmm15, %%xmm15\n\t"
#endif
            "vpxord %%zmm16, %%zmm16, %%zmm16\n\t"
            "vpxord %%zmm17, %%zmm17, %%zmm17\n\t"
            "vpxord %%zmm18, %%zmm18, %%zmm18\n\t"
            "vpxord %%zmm19, %%zmm19, %%zmm19\n\t"
            "vpxord %%zmm20, %%zmm20, %%zmm20\n\t"
            "vpxord %%zmm21, %%zmm21, %%zmm21\n\t"
            "vpxord %%zmm22, %%zmm22, %%zmm22\n\t"
            "vpxord %%zmm23, %%zmm23, %%zmm23\n\t"
            "vpxord %%zmm24, %%zmm24, %%zmm24\n\t"
            "vpxord %%zmm25, %%zmm25, %%zmm25\n\t"
            "vpxord %%zmm26, %%zmm26, %%zmm26\n\t"
            "vpxord %%zmm27, %%zmm27, %%zmm27\n\t"
            "vpxord %%zmm28, %%zmm28, %%zmm28\n\t"
            "vpxord %%zmm29, %%zmm29, %%zmm29\n\t"
            "vpxord %%zmm30, %%zmm30, %%zmm30\n\t"
            "vpxord %%zmm31, %%zmm31, %%zmm31\n\t"
            "kxorw %%k1, %%k1, %%k1\n\t"
            "kxorw %%k2, %%k2, %%k2\n\t"
            "kxorw %%k3, %%k3, %%k3\n\t"
            "kxorw %%k4, %%k4, %%k4\n\t"
            "kxorw %%k5, %%k5, %%k5\n\t"
            "kxorw %%k6, %%k6, %%k6\n\t"
            "kxorw %%k7, %%k7, %%k7\n\t"
            "vzeroupper\n\t"
#if !defined(_WIN32) && !defined(__CYGWIN__)
            "xorl %%esi, %%esi\n\t"
            "xorl %%edi, %%edi\n\t"
#endif
            "xorl %%eax, %%eax\n\t"
            "xorl %%ecx, %%ecx\n\t"
            "xorl %%edx, %%edx\n\t"
            "xorl %%r8d, %%r8d\n\t"
            "xorl %%r9d, %%r9d\n\t"
            "xorl %%r10d, %%r10d\n\t"
            "xorl %%r11d, %%r11d"
            :
            :
            : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
              "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
#if !defined(_WIN32) && !defined(__CYGWIN__)
              "rsi", "rdi",
              "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
              "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
#endif
#if defined(__AVX512F__)
              "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23",
              "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31",
              "k1", "k2", "k3", "k4", "k5", "k6", "k7",
#endif
              "cc", "memory");
        return;
    }
    if (areion_pq_has_vex()) {
        __asm__ __volatile__(
            "vpxor %%xmm0, %%xmm0, %%xmm0\n\t"
            "vpxor %%xmm1, %%xmm1, %%xmm1\n\t"
            "vpxor %%xmm2, %%xmm2, %%xmm2\n\t"
            "vpxor %%xmm3, %%xmm3, %%xmm3\n\t"
            "vpxor %%xmm4, %%xmm4, %%xmm4\n\t"
            "vpxor %%xmm5, %%xmm5, %%xmm5\n\t"
#if !defined(_WIN32) && !defined(__CYGWIN__)
            "vpxor %%xmm6, %%xmm6, %%xmm6\n\t"
            "vpxor %%xmm7, %%xmm7, %%xmm7\n\t"
            "vpxor %%xmm8, %%xmm8, %%xmm8\n\t"
            "vpxor %%xmm9, %%xmm9, %%xmm9\n\t"
            "vpxor %%xmm10, %%xmm10, %%xmm10\n\t"
            "vpxor %%xmm11, %%xmm11, %%xmm11\n\t"
            "vpxor %%xmm12, %%xmm12, %%xmm12\n\t"
            "vpxor %%xmm13, %%xmm13, %%xmm13\n\t"
            "vpxor %%xmm14, %%xmm14, %%xmm14\n\t"
            "vpxor %%xmm15, %%xmm15, %%xmm15\n\t"
#endif
            "vzeroupper\n\t"
#if !defined(_WIN32) && !defined(__CYGWIN__)
            "xorl %%esi, %%esi\n\t"
            "xorl %%edi, %%edi\n\t"
#endif
            "xorl %%eax, %%eax\n\t"
            "xorl %%ecx, %%ecx\n\t"
            "xorl %%edx, %%edx\n\t"
            "xorl %%r8d, %%r8d\n\t"
            "xorl %%r9d, %%r9d\n\t"
            "xorl %%r10d, %%r10d\n\t"
            "xorl %%r11d, %%r11d"
            :
            :
            : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
              "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
#if !defined(_WIN32) && !defined(__CYGWIN__)
              "rsi", "rdi",
              "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
              "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
#endif
              "cc", "memory");
        return;
    }
    __asm__ __volatile__(
        "pxor %%xmm0, %%xmm0\n\t"
        "pxor %%xmm1, %%xmm1\n\t"
        "pxor %%xmm2, %%xmm2\n\t"
        "pxor %%xmm3, %%xmm3\n\t"
        "pxor %%xmm4, %%xmm4\n\t"
        "pxor %%xmm5, %%xmm5\n\t"
#if !defined(_WIN32) && !defined(__CYGWIN__)
        "pxor %%xmm6, %%xmm6\n\t"
        "pxor %%xmm7, %%xmm7\n\t"
        "pxor %%xmm8, %%xmm8\n\t"
        "pxor %%xmm9, %%xmm9\n\t"
        "pxor %%xmm10, %%xmm10\n\t"
        "pxor %%xmm11, %%xmm11\n\t"
        "pxor %%xmm12, %%xmm12\n\t"
        "pxor %%xmm13, %%xmm13\n\t"
        "pxor %%xmm14, %%xmm14\n\t"
        "pxor %%xmm15, %%xmm15\n\t"
        "xorl %%esi, %%esi\n\t"
        "xorl %%edi, %%edi\n\t"
#endif
        "xorl %%eax, %%eax\n\t"
        "xorl %%ecx, %%ecx\n\t"
        "xorl %%edx, %%edx\n\t"
        "xorl %%r8d, %%r8d\n\t"
        "xorl %%r9d, %%r9d\n\t"
        "xorl %%r10d, %%r10d\n\t"
        "xorl %%r11d, %%r11d"
        :
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
#if !defined(_WIN32) && !defined(__CYGWIN__)
          "rsi", "rdi",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
          "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
#endif
          "cc", "memory");
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__aarch64__) || defined(_M_ARM64))
    __asm__ __volatile__(
        "eor v0.16b, v0.16b, v0.16b\n\t"
        "eor v1.16b, v1.16b, v1.16b\n\t"
        "eor v2.16b, v2.16b, v2.16b\n\t"
        "eor v3.16b, v3.16b, v3.16b\n\t"
        "eor v4.16b, v4.16b, v4.16b\n\t"
        "eor v5.16b, v5.16b, v5.16b\n\t"
        "eor v6.16b, v6.16b, v6.16b\n\t"
        "eor v7.16b, v7.16b, v7.16b\n\t"
        "eor v16.16b, v16.16b, v16.16b\n\t"
        "eor v17.16b, v17.16b, v17.16b\n\t"
        "eor v18.16b, v18.16b, v18.16b\n\t"
        "eor v19.16b, v19.16b, v19.16b\n\t"
        "eor v20.16b, v20.16b, v20.16b\n\t"
        "eor v21.16b, v21.16b, v21.16b\n\t"
        "eor v22.16b, v22.16b, v22.16b\n\t"
        "eor v23.16b, v23.16b, v23.16b\n\t"
        "eor v24.16b, v24.16b, v24.16b\n\t"
        "eor v25.16b, v25.16b, v25.16b\n\t"
        "eor v26.16b, v26.16b, v26.16b\n\t"
        "eor v27.16b, v27.16b, v27.16b\n\t"
        "eor v28.16b, v28.16b, v28.16b\n\t"
        "eor v29.16b, v29.16b, v29.16b\n\t"
        "eor v30.16b, v30.16b, v30.16b\n\t"
        "eor v31.16b, v31.16b, v31.16b\n\t"
        "mov v8.d[1], xzr\n\t"
        "mov v9.d[1], xzr\n\t"
        "mov v10.d[1], xzr\n\t"
        "mov v11.d[1], xzr\n\t"
        "mov v12.d[1], xzr\n\t"
        "mov v13.d[1], xzr\n\t"
        "mov v14.d[1], xzr\n\t"
        "mov v15.d[1], xzr\n\t"
        "mov x0, xzr\n\t"
        "mov x1, xzr\n\t"
        "mov x2, xzr\n\t"
        "mov x3, xzr\n\t"
        "mov x4, xzr\n\t"
        "mov x5, xzr\n\t"
        "mov x6, xzr\n\t"
        "mov x7, xzr\n\t"
        "mov x8, xzr\n\t"
        "mov x9, xzr\n\t"
        "mov x10, xzr\n\t"
        "mov x11, xzr\n\t"
        "mov x12, xzr\n\t"
        "mov x13, xzr\n\t"
        "mov x14, xzr\n\t"
        "mov x15, xzr\n\t"
        "mov x16, xzr\n\t"
#if !defined(__APPLE__) && !defined(_WIN32) && !defined(__ANDROID__) && !defined(__Fuchsia__)
        "mov x17, xzr\n\t"
        "mov x18, xzr"
#else
        "mov x17, xzr"
#endif
        :
        :
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17",
#if !defined(__APPLE__) && !defined(_WIN32) && !defined(__ANDROID__) && !defined(__Fuchsia__)
          "x18",
#endif
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
          "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
          "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
          "memory");
#else
    areion_pq_clobber_scratch_gprs_asm();
#endif
}
#else
static inline void areion_pq_clobber_scratch_gprs(void) {
    areion_pq_compiler_barrier();
}
#endif

/* =========================================================================
 * Pure-C Software Entry Points (areion_pq_purec.c)
 * ========================================================================= */

AREION_PQ_INTERNAL void areion_pq_extract_witness256_purec(
    uint8_t c[32], uint8_t w[288],
    const uint8_t m[32], const uint8_t k1[32], const uint8_t k2[32],
    const uint8_t rc[10][16]);

AREION_PQ_INTERNAL void areion_pq_gf128_mul_core(
    uint8_t out[16], const uint8_t a[16], const uint8_t b[16]);

AREION_PQ_INTERNAL void areion_pq_gf128_mul_purec(
    uint8_t out[16], const uint8_t a[16], const uint8_t b[16]);

AREION_PQ_INTERNAL void areion_pq_gf128_polymac_purec(
    uint8_t acc[16], const uint8_t *a, const uint8_t *b, size_t count, const uint8_t chi[16]);

AREION_PQ_INTERNAL void areion_pq_vole_xor_row_core(
    uint8_t *dst, const uint8_t *src, size_t len);

AREION_PQ_INTERNAL void areion_pq_vole_xor_row_purec(
    uint8_t *dst, const uint8_t *src, size_t len);

AREION_PQ_INTERNAL void areion_pq_wots_chain256x4_purec(
    uint8_t out[4][32], const uint8_t in[4][32], const uint8_t adrs[4][32],
    const uint8_t kpub1[32], const uint8_t kpub2[32],
    uint32_t start_step, uint32_t steps);

/* =========================================================================
 * Dispatched Hardware/Software Hooks (areion_pq_{amd64,arm64,other}.c)
 * ========================================================================= */

#if !defined(AREION_PQ_FORCE_PORTABLE) && !defined(AREION_FORCE_PORTABLE) && \
    (defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64))
#define AREION_PQ_HAS_HW_WITNESS 1
static inline int areion_pq_has_hw_extract_witness256(void) {
    return (areion_pq_active_tier() != AREION_PQ_TIER_PUREC) ? 1 : 0;
}
#else
#define AREION_PQ_HAS_HW_WITNESS 0
#endif

AREION_PQ_INTERNAL void areion_pq_dispatch_extract_witness256(
    uint8_t c[32], uint8_t w[288],
    const uint8_t m[32], const uint8_t k1[32], const uint8_t k2[32],
    const uint8_t rc[10][16]);

AREION_PQ_INTERNAL void areion_pq_dispatch_gf128_mul(
    uint8_t out[16], const uint8_t a[16], const uint8_t b[16]);

AREION_PQ_INTERNAL void areion_pq_dispatch_gf128_mul_nowipe(
    uint8_t out[16], const uint8_t a[16], const uint8_t b[16]);

AREION_PQ_INTERNAL void areion_pq_dispatch_gf128_polymac(
    uint8_t acc[16], const uint8_t *a, const uint8_t *b, size_t count, const uint8_t chi[16]);

AREION_PQ_INTERNAL void areion_pq_dispatch_vole_xor_row(
    uint8_t *dst, const uint8_t *src, size_t len);

AREION_PQ_INTERNAL void areion_pq_dispatch_vole_xor_row_nowipe(
    uint8_t *dst, const uint8_t *src, size_t len);

/* =========================================================================
 * Architecture-Specific Assembly Kernels (areion_pq_{amd64,arm64}.S)
 * ========================================================================= */

#if (defined(__x86_64__) || defined(_M_X64)) && !defined(AREION_PQ_FORCE_PORTABLE) && !defined(AREION_FORCE_PORTABLE)
extern void areion_pq_extract_witness256_aesni(
    uint8_t c[32], uint8_t w[288],
    const uint8_t m[32], const uint8_t k1[32], const uint8_t k2[32],
    const uint8_t rc[10][16]) AREION_PQ_INTERNAL;
extern void areion_pq_extract_witness256_vex(
    uint8_t c[32], uint8_t w[288],
    const uint8_t m[32], const uint8_t k1[32], const uint8_t k2[32],
    const uint8_t rc[10][16]) AREION_PQ_INTERNAL;

extern void areion_pq_gf128_mul_pclmul(
    uint8_t out[16], const uint8_t a[16], const uint8_t b[16]) AREION_PQ_INTERNAL;
extern void areion_pq_gf128_mul_vpclmul(
    uint8_t out[16], const uint8_t a[16], const uint8_t b[16]) AREION_PQ_INTERNAL;

extern void areion_pq_gf128_polymac_pclmul(
    uint8_t acc[16], const uint8_t *a, const uint8_t *b, size_t count, const uint8_t chi[16]) AREION_PQ_INTERNAL;
extern void areion_pq_gf128_polymac_vpclmul(
    uint8_t acc[16], const uint8_t *a, const uint8_t *b, size_t count, const uint8_t chi[16]) AREION_PQ_INTERNAL;

extern void areion_pq_vole_xor_row_sse2(
    uint8_t *dst, const uint8_t *src, size_t len) AREION_PQ_INTERNAL;
extern void areion_pq_vole_xor_row_avx2(
    uint8_t *dst, const uint8_t *src, size_t len) AREION_PQ_INTERNAL;
extern void areion_pq_vole_xor_row_avx512(
    uint8_t *dst, const uint8_t *src, size_t len) AREION_PQ_INTERNAL;
#endif

#if (defined(__aarch64__) || defined(_M_ARM64)) && !defined(AREION_PQ_FORCE_PORTABLE) && !defined(AREION_FORCE_PORTABLE)
extern void areion_pq_extract_witness256_arm64(
    uint8_t c[32], uint8_t w[288],
    const uint8_t m[32], const uint8_t k1[32], const uint8_t k2[32],
    const uint8_t rc[10][16]) AREION_PQ_INTERNAL;

extern void areion_pq_gf128_mul_pmull(
    uint8_t out[16], const uint8_t a[16], const uint8_t b[16]) AREION_PQ_INTERNAL;

extern void areion_pq_gf128_polymac_pmull(
    uint8_t acc[16], const uint8_t *a, const uint8_t *b, size_t count, const uint8_t chi[16]) AREION_PQ_INTERNAL;

extern void areion_pq_vole_xor_row_neon(
    uint8_t *dst, const uint8_t *src, size_t len) AREION_PQ_INTERNAL;
#endif

#endif /* AREION_PQ_INTERNAL_H */
