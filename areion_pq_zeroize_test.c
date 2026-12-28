/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 *
 * Zeroization, stack-frame, SIMD/GPR register-hygiene, and Timecop verification
 * suite for areion-pq-c.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "areion_pq.h"
#include "areion_pq_internal.h"
#ifndef AREION_API
#define AREION_API
#endif
#include "areion.h"

#if defined(AREION_PQ_TIMECOP)
#include <valgrind/memcheck.h>
#define TIMECOP_POISON(ptr, len) VALGRIND_MAKE_MEM_UNDEFINED((ptr), (len))
#define TIMECOP_UNPOISON(ptr, len) VALGRIND_MAKE_MEM_DEFINED((ptr), (len))
#else
#define TIMECOP_POISON(ptr, len) ((void)(ptr), (void)(len))
#define TIMECOP_UNPOISON(ptr, len) ((void)(ptr), (void)(len))
#endif

#define AREION_PQ_RESIDUE_PAD_WORDS 256U
#define AREION_PQ_RESIDUE_WINDOW    (16UL * 1024UL)
#define AREION_PQ_STACK_WORDS       (AREION_PQ_RESIDUE_WINDOW / 8UL)
#define AREION_PQ_SIMD_WORDS        96U
#define AREION_PQ_TOTAL_WORDS       (AREION_PQ_STACK_WORDS + AREION_PQ_SIMD_WORDS)
#define AREION_PQ_RESIDUE_SENTINEL  0x5A5A5A5A5A5A5A5AULL
#define AREION_PQ_MAX_TARGETS       1024U

#if defined(__SANITIZE_ADDRESS__) || __has_feature(address_sanitizer) || __has_feature(memory_sanitizer)
#define AREION_PQ_SANITIZER_NO_STACK_PROBE 1
#else
#define AREION_PQ_SANITIZER_NO_STACK_PROBE 0
#endif

static int g_zeroize_failures = 0;
static volatile uint64_t g_areion_pq_sink = 0;

#if !defined(AREION_PQ_FORCE_PORTABLE) && !defined(AREION_FORCE_PORTABLE) && \
    (defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64))
#define AREION_PQ_HAS_ASM_TEST_HELPERS 1
#else
#define AREION_PQ_HAS_ASM_TEST_HELPERS 0
static void areion_pq_dump_simd_regs(uint64_t *dst, int has_avx512) {
    (void)has_avx512;
    memset(dst, 0, AREION_PQ_SIMD_WORDS * sizeof(uint64_t));
}
#endif

typedef void (*areion_pq_probe_cb_t)(const void *ctx);

/* =========================================================================
 * 16 KiB Stack Sentinel Window & Register Residue Harness
 * ========================================================================= */

#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
static AREION_PQ_NOINLINE uintptr_t seed_or_read_stack_window(
    int read_mode, uint64_t out[AREION_PQ_STACK_WORDS]) {
    volatile uint64_t window[AREION_PQ_STACK_WORDS];
    volatile uintptr_t addr = (uintptr_t)&window[0];
    size_t i;
    if (read_mode == 0) {
        for (i = 0; i < AREION_PQ_STACK_WORDS; i++) {
            window[i] = AREION_PQ_RESIDUE_SENTINEL;
        }
    } else {
#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__aarch64__))
        {
            /* Tell Valgrind Memcheck that the stack window being inspected is defined. */
            volatile unsigned long vg_args[6];
            unsigned long vg_res = 0UL;
            vg_args[0] = 0x4d430002UL; /* VG_USERREQ__MAKE_MEM_DEFINED */
            vg_args[1] = (unsigned long)addr;
            vg_args[2] = (unsigned long)sizeof(window);
            vg_args[3] = 0UL;
            vg_args[4] = 0UL;
            vg_args[5] = 0UL;
#if defined(__x86_64__)
            __asm__ __volatile__(
                "rolq $3,  %%rdi ; rolq $13, %%rdi\n\t"
                "rolq $61, %%rdi ; rolq $51, %%rdi\n\t"
                "xchgq %%rbx, %%rbx"
                : "=d"(vg_res)
                : "a"(&vg_args[0]), "0"(0UL)
                : "cc", "memory");
#else
            __asm__ __volatile__(
                "mov x3, %1\n\t"
                "mov x4, %2\n\t"
                "ror x12, x12, #3  ; ror x12, x12, #13\n\t"
                "ror x12, x12, #51 ; ror x12, x12, #61\n\t"
                "orr x10, x10, x10\n\t"
                "mov %0, x3"
                : "=r"(vg_res)
                : "r"(0UL), "r"(&vg_args[0])
                : "cc", "memory", "x3", "x4");
#endif
            (void)vg_res;
        }
#endif
        for (i = 0; i < AREION_PQ_STACK_WORDS; i++) {
            out[i] = window[i];
        }
    }
    areion_pq_compiler_barrier();
    return addr;
}
#endif

static AREION_PQ_NOINLINE uint64_t areion_pq_residue_deep(
    areion_pq_probe_cb_t fn, const void *ctx, size_t idx,
    uint64_t regs[AREION_PQ_SIMD_WORDS], int avx512) {
    volatile uint64_t pad[AREION_PQ_RESIDUE_PAD_WORDS];
    volatile size_t vidx = idx;
    pad[vidx % AREION_PQ_RESIDUE_PAD_WORDS] = 1ULL;
    pad[(vidx + 7U) % AREION_PQ_RESIDUE_PAD_WORDS] = 2ULL;
    pad[(vidx + 63U) % AREION_PQ_RESIDUE_PAD_WORDS] = 3ULL;
    pad[(vidx + 255U) % AREION_PQ_RESIDUE_PAD_WORDS] = 4ULL;
    areion_pq_dump_simd_regs(regs, avx512);
    AREION_PQ_MSAN_UNPOISON(regs, AREION_PQ_SIMD_WORDS * sizeof(uint64_t));
    areion_pq_clobber_scratch_gprs();
    fn(ctx);
    areion_pq_dump_simd_regs(regs, avx512);
    AREION_PQ_MSAN_UNPOISON(regs, AREION_PQ_SIMD_WORDS * sizeof(uint64_t));
    return pad[(vidx + 7U) % AREION_PQ_RESIDUE_PAD_WORDS] ^
           pad[(vidx + 255U) % AREION_PQ_RESIDUE_PAD_WORDS];
}

static AREION_PQ_NOINLINE size_t capture_areion_pq_frame_and_reg_residue(
    areion_pq_probe_cb_t fn, const void *ctx, uint64_t dst[AREION_PQ_TOTAL_WORDS]) {
    uint64_t simd[AREION_PQ_SIMD_WORDS];
    int avx512 = (areion_pq_tier_code() == AREION_PQ_TIER_AVX512) ? 1 : 0;
#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
    uintptr_t a0, a1;
    size_t i, written = 0;
#endif

    memset(simd, 0, sizeof(simd));
#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
    a0 = seed_or_read_stack_window(0, dst);
#endif
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64))
    __asm__ __volatile__(
        "xorl %%ebx, %%ebx\n\t"
        "xorl %%r12d, %%r12d\n\t"
        "xorl %%r13d, %%r13d\n\t"
        "xorl %%r14d, %%r14d\n\t"
        "xorl %%r15d, %%r15d\n\t"
#if defined(_WIN32) || defined(__CYGWIN__)
        "xorl %%esi, %%esi\n\t"
        "xorl %%edi, %%edi\n\t"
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
        : : : "rbx", "r12", "r13", "r14", "r15", "rsi", "rdi",
              "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
              "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory"
#else
        : : : "rbx", "r12", "r13", "r14", "r15", "memory"
#endif
    );
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__aarch64__) || defined(_M_ARM64))
    __asm__ __volatile__(
#if !defined(__APPLE__) && !defined(_WIN32) && !defined(__ANDROID__) && !defined(__Fuchsia__)
        "mov x18, xzr\n\t"
#endif
        "mov x19, xzr\n\t"
        "mov x20, xzr\n\t"
        "mov x21, xzr\n\t"
        "mov x22, xzr\n\t"
        "mov x23, xzr\n\t"
        "mov x24, xzr\n\t"
        "mov x25, xzr\n\t"
        "mov x26, xzr\n\t"
        "mov x27, xzr\n\t"
        "mov x28, xzr\n\t"
        "eor v8.16b, v8.16b, v8.16b\n\t"
        "eor v9.16b, v9.16b, v9.16b\n\t"
        "eor v10.16b, v10.16b, v10.16b\n\t"
        "eor v11.16b, v11.16b, v11.16b\n\t"
        "eor v12.16b, v12.16b, v12.16b\n\t"
        "eor v13.16b, v13.16b, v13.16b\n\t"
        "eor v14.16b, v14.16b, v14.16b\n\t"
        "eor v15.16b, v15.16b, v15.16b\n\t"
        : : :
#if !defined(__APPLE__) && !defined(_WIN32) && !defined(__ANDROID__) && !defined(__Fuchsia__)
              "x18",
#endif
              "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
              "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", "memory"
    );
#endif
    g_areion_pq_sink = areion_pq_residue_deep(fn, ctx, 0U, simd, avx512);
#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
    a1 = seed_or_read_stack_window(1, dst);

    if (a0 != a1) {
        (void)fprintf(stderr, "FAIL: stack window address mismatch (0x%llx != 0x%llx)\n",
                      (unsigned long long)a0, (unsigned long long)a1);
        g_zeroize_failures++;
    }

    memcpy(&dst[AREION_PQ_STACK_WORDS], simd, sizeof(simd));

    for (i = 0; i < AREION_PQ_STACK_WORDS; i++) {
        if (dst[i] != AREION_PQ_RESIDUE_SENTINEL) {
            written++;
        }
    }
    return written;
#else
    memset(dst, 0, AREION_PQ_STACK_WORDS * sizeof(uint64_t));
    memcpy(&dst[AREION_PQ_STACK_WORDS], simd, sizeof(simd));
    return 1U;
#endif
}

/* =========================================================================
 * Target Word Extraction & Window Scanners
 * ========================================================================= */

typedef struct {
    uint64_t words[AREION_PQ_MAX_TARGETS];
    size_t count;
} target_list_t;

static void targets_init(target_list_t *t) {
    t->count = 0;
}

static void targets_add_bytes(target_list_t *t, const uint8_t *buf, size_t len) {
    size_t i;
    for (i = 0; i + 8 <= len; i += 8) {
        uint64_t w_le = areion_pq_load_le64(&buf[i]);
        uint64_t w_native = 0;
        memcpy(&w_native, &buf[i], 8);
        if (w_le != 0ULL && w_le != AREION_PQ_RESIDUE_SENTINEL &&
            t->count < AREION_PQ_MAX_TARGETS) {
            t->words[t->count++] = w_le;
        }
        if (w_native != 0ULL && w_native != AREION_PQ_RESIDUE_SENTINEL &&
            w_native != w_le && t->count < AREION_PQ_MAX_TARGETS) {
            t->words[t->count++] = w_native;
        }
    }
}

static bool scan_for_areion_pq_words(
    const uint64_t window[AREION_PQ_TOTAL_WORDS], const target_list_t *targets,
    uint64_t *leaked_word, size_t *leaked_off) {
    size_t i, j;
    for (i = 0; i < AREION_PQ_TOTAL_WORDS; i++) {
        uint64_t w = window[i];
        if (w == 0ULL || (i < AREION_PQ_STACK_WORDS && w == AREION_PQ_RESIDUE_SENTINEL)) {
            continue;
        }
        for (j = 0; j < targets->count; j++) {
            uint64_t t = targets->words[j];
            if (t != 0ULL && w == t) {
                *leaked_word = t;
                *leaked_off = i * 8U;
                return true;
            }
        }
    }
    return false;
}

#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
static bool scan_for_areion_pq_words_in_stack(
    const uint64_t window[AREION_PQ_TOTAL_WORDS], const target_list_t *targets,
    uint64_t *leaked_word, size_t *leaked_off) {
    size_t i, j;
    for (i = 0; i < AREION_PQ_STACK_WORDS; i++) {
        uint64_t w = window[i];
        if (w == 0ULL || w == AREION_PQ_RESIDUE_SENTINEL) {
            continue;
        }
        for (j = 0; j < targets->count; j++) {
            uint64_t t = targets->words[j];
            if (t != 0ULL && w == t) {
                *leaked_word = t;
                *leaked_off = i * 8U;
                return true;
            }
        }
    }
    return false;
}
#endif

#if AREION_PQ_HAS_ASM_TEST_HELPERS
static bool scan_for_areion_pq_words_in_regs(
    const uint64_t window[AREION_PQ_TOTAL_WORDS], const target_list_t *targets,
    uint64_t *leaked_word, size_t *leaked_off) {
    size_t i, j;
    for (i = AREION_PQ_STACK_WORDS; i < AREION_PQ_TOTAL_WORDS; i++) {
        uint64_t w = window[i];
        if (w == 0ULL) {
            continue;
        }
        for (j = 0; j < targets->count; j++) {
            uint64_t t = targets->words[j];
            if (t != 0ULL && w == t) {
                *leaked_word = t;
                *leaked_off = i * 8U;
                return true;
            }
        }
    }
    return false;
}
#endif

static void assert_no_leak(
    const char *tier_name, const char *op_name, size_t written,
    const uint64_t res[AREION_PQ_TOTAL_WORDS], const target_list_t *targets) {
    uint64_t word = 0;
    size_t off = 0;
    if (written == 0) {
        (void)fprintf(stderr, "FAIL [%s] %s: probe missed stack window\n", tier_name, op_name);
        g_zeroize_failures++;
        return;
    }
    if (scan_for_areion_pq_words(res, targets, &word, &off)) {
        const char *where = (off < AREION_PQ_RESIDUE_WINDOW) ? "stack" : "SIMD/GPR register";
        (void)fprintf(stderr, "FAIL [%s] %s leaked word 0x%016llx in %s at offset %u\n",
                      tier_name, op_name, (unsigned long long)word, where, (unsigned)off);
        g_zeroize_failures++;
    }
}

/* =========================================================================
 * 1. Direct areion_pq_zeroize() Functional Verification
 * ========================================================================= */

static void test_zeroize_primitive(void) {
    uint8_t buf[1056];
    static const size_t sizes[] = {0, 1, 7, 15, 16, 31, 32, 63, 64, 128, 256, 512, 1024};
    size_t s_idx;

    areion_pq_zeroize(NULL, 0);
    areion_pq_zeroize(NULL, 64);

    for (s_idx = 0; s_idx < sizeof(sizes) / sizeof(sizes[0]); s_idx++) {
        size_t n = sizes[s_idx];
        size_t off;
        for (off = 0; off < 16; off++) {
            size_t i;
            memset(buf, 0xCC, sizeof(buf));
            areion_pq_zeroize(buf + off, n);
            for (i = 0; i < off; i++) {
                if (buf[i] != 0xCCu) {
                    (void)fprintf(stderr, "FAIL: areion_pq_zeroize clobbered prefix at off=%zu\n", off);
                    g_zeroize_failures++;
                    return;
                }
            }
            for (i = 0; i < n; i++) {
                if (buf[off + i] != 0x00u) {
                    (void)fprintf(stderr, "FAIL: areion_pq_zeroize failed at n=%zu off=%zu idx=%zu\n",
                                  n, off, i);
                    g_zeroize_failures++;
                    return;
                }
            }
            for (i = off + n; i < sizeof(buf); i++) {
                if (buf[i] != 0xCCu) {
                    (void)fprintf(stderr, "FAIL: areion_pq_zeroize clobbered suffix at n=%zu off=%zu\n",
                                  n, off);
                    g_zeroize_failures++;
                    return;
                }
            }
        }
    }
    printf("areion_pq_zeroize primitive ... OK\n");
}

/* =========================================================================
 * 2. Negative Controls (Proving Stack & SIMD/GPR Leak Detection)
 * ========================================================================= */

#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
typedef struct {
    uint64_t secret;
    size_t idx;
} neg_stack_ctx_t;

static AREION_PQ_NOINLINE void leaky_areion_pq_frame(uint64_t secret, size_t idx) {
    volatile uint64_t frame[64];
    size_t j;
    for (j = 0; j < 64; j++) {
        frame[j] = secret;
    }
    g_areion_pq_sink = frame[(idx + 1U) % 64U];
}

static void cb_neg_stack(const void *p) {
    const neg_stack_ctx_t *c = (const neg_stack_ctx_t *)p;
    leaky_areion_pq_frame(c->secret, c->idx);
}
#endif

#if AREION_PQ_HAS_ASM_TEST_HELPERS
static void cb_neg_regs(const void *p) {
    const uint64_t *masked = (const uint64_t *)p;
    areion_pq_dirty_simd_reg_for_test(*masked);
}
#if (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__) && \
    !defined(__APPLE__) && !defined(_WIN32) && !defined(__ANDROID__) && !defined(__Fuchsia__)
static AREION_PQ_NOINLINE void dirty_arm64_x18_for_test(uint64_t masked) {
    __asm__ __volatile__(
        "mov x18, %0\n\t"
        "mov x0, #0x5555555555555555\n\t"
        "eor x18, x18, x0\n\t"
        "mov x0, xzr"
        :
        : "r"(masked)
        : "x0", "x18", "memory");
}
static void cb_neg_arm64_x18(const void *p) {
    const uint64_t *masked = (const uint64_t *)p;
    dirty_arm64_x18_for_test(*masked);
}
#endif
#endif

static void test_negative_controls(uint64_t res[AREION_PQ_TOTAL_WORDS]) {
    res[0] = 0;

#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
    {
        const uint64_t stack_canary = 0xCAFEBABE13579BDFULL;
        neg_stack_ctx_t sctx;
        target_list_t targets;
        uint64_t leaked = 0;
        size_t off = 0;
        size_t written;

        sctx.secret = stack_canary;
        sctx.idx = 3U;
        written = capture_areion_pq_frame_and_reg_residue(cb_neg_stack, &sctx, res);
        targets_init(&targets);
        targets.words[targets.count++] = stack_canary;
        if (written == 0 || !scan_for_areion_pq_words_in_stack(res, &targets, &leaked, &off)) {
            (void)fprintf(stderr, "FAIL: NegativeControl_Stack did not detect intentional stack canary\n");
            g_zeroize_failures++;
        } else {
            printf("NegativeControl_Stack ... OK (caught 0x%016llx at stack offset %u)\n",
                   (unsigned long long)leaked, (unsigned)off);
        }
    }
#else
    printf("NegativeControl_Stack ... SKIPPED (sanitizer fake-stack/shadow active)\n");
#endif

#if AREION_PQ_HAS_ASM_TEST_HELPERS
    {
        const uint64_t mask = 0x5555555555555555ULL;
        const uint64_t reg_secret = 0xFEEDFACECAFEBEEFULL;
        uint64_t masked = reg_secret ^ mask;
        target_list_t targets;
        uint64_t leaked = 0;
        size_t off = 0;
        size_t written;

        written = capture_areion_pq_frame_and_reg_residue(cb_neg_regs, &masked, res);
        targets_init(&targets);
        targets.words[targets.count++] = reg_secret;
        if (written == 0 || !scan_for_areion_pq_words_in_regs(res, &targets, &leaked, &off)) {
            (void)fprintf(stderr, "FAIL: NegativeControl_SIMDAndGPR did not detect intentional SIMD/GPR canary\n");
            g_zeroize_failures++;
        } else {
            printf("NegativeControl_SIMDAndGPR ... OK (caught 0x%016llx at reg dump offset %u)\n",
                   (unsigned long long)leaked, (unsigned)(off - AREION_PQ_RESIDUE_WINDOW));
        }
    }
#if (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__) && \
    !defined(__APPLE__) && !defined(_WIN32) && !defined(__ANDROID__) && !defined(__Fuchsia__)
    {
        const uint64_t mask = 0x5555555555555555ULL;
        const uint64_t x18_secret = 0xDCBA9876543210FEULL;
        uint64_t masked = x18_secret ^ mask;
        target_list_t targets;
        uint64_t leaked = 0;
        size_t off = 0;
        size_t written;

        written = capture_areion_pq_frame_and_reg_residue(cb_neg_arm64_x18, &masked, res);
        targets_init(&targets);
        targets.words[targets.count++] = x18_secret;
        if (written == 0 || !scan_for_areion_pq_words_in_regs(res, &targets, &leaked, &off)) {
            (void)fprintf(stderr, "FAIL: NegativeControl_ARM64_X18 did not detect intentional x18 canary\n");
            g_zeroize_failures++;
        } else {
            printf("NegativeControl_ARM64_X18 ... OK (caught 0x%016llx at reg dump offset %u)\n",
                   (unsigned long long)leaked, (unsigned)(off - AREION_PQ_RESIDUE_WINDOW));
        }
    }
#endif
#endif
}

/* =========================================================================
 * 3. Direct $0-Frame Assembly Kernel Hygiene Verification
 * ========================================================================= */

#if AREION_PQ_HAS_ASM_TEST_HELPERS
typedef void (*kern_witness_fn)(
    uint8_t c[32], uint8_t w[288],
    const uint8_t m[32], const uint8_t k1[32], const uint8_t k2[32],
    const uint8_t rc[10][16]);

typedef struct {
    kern_witness_fn fn;
    uint8_t *c;
    uint8_t *w;
    const uint8_t *m;
    const uint8_t *k1;
    const uint8_t *k2;
} kern_witness_ctx_t;

static void cb_kern_witness(const void *p) {
    const kern_witness_ctx_t *ctx = (const kern_witness_ctx_t *)p;
    ctx->fn(ctx->c, ctx->w, ctx->m, ctx->k1, ctx->k2, areion_pq_rc_p1);
}

static void run_kern_witness(
    const char *tier_name, const char *name, kern_witness_fn fn,
    uint64_t res[AREION_PQ_TOTAL_WORDS]) {
    AREION_PQ_ALIGN64 uint8_t m[32], k1[32], k2[32], c[32], w[288];
    kern_witness_ctx_t ctx;
    target_list_t targets;
    size_t i, written;

    for (i = 0; i < 32; i++) {
        m[i]  = (uint8_t)(0x11U + i * 3U);
        k1[i] = (uint8_t)(0x37U + i * 5U);
        k2[i] = (uint8_t)(0x73U + i * 7U);
    }
    memset(c, 0, sizeof(c));
    memset(w, 0, sizeof(w));
    ctx.fn = fn;
    ctx.c = c;
    ctx.w = w;
    ctx.m = m;
    ctx.k1 = k1;
    ctx.k2 = k2;
    written = capture_areion_pq_frame_and_reg_residue(cb_kern_witness, &ctx, res);
    AREION_PQ_MSAN_UNPOISON(c, sizeof(c));
    AREION_PQ_MSAN_UNPOISON(w, sizeof(w));
    targets_init(&targets);
    targets_add_bytes(&targets, m, sizeof(m));
    targets_add_bytes(&targets, k1, sizeof(k1));
    targets_add_bytes(&targets, k2, sizeof(k2));
    targets_add_bytes(&targets, c, sizeof(c));
    targets_add_bytes(&targets, w, 128U);
    assert_no_leak(tier_name, name, written, res, &targets);
}

typedef void (*kern_witness_asura_fn)(
    uint8_t c[32], uint8_t w[352],
    const uint8_t m[32], const uint8_t key[32], const uint8_t tweak[16]);

typedef struct {
    kern_witness_asura_fn fn;
    uint8_t *c;
    uint8_t *w;
    const uint8_t *m;
    const uint8_t *key;
    const uint8_t *tweak;
} kern_witness_asura_ctx_t;

static void cb_kern_witness_asura(const void *p) {
    const kern_witness_asura_ctx_t *ctx = (const kern_witness_asura_ctx_t *)p;
    ctx->fn(ctx->c, ctx->w, ctx->m, ctx->key, ctx->tweak);
}

static void run_kern_witness_asura(
    const char *tier_name, const char *name, kern_witness_asura_fn fn,
    uint64_t res[AREION_PQ_TOTAL_WORDS]) {
    AREION_PQ_ALIGN64 uint8_t m[32], key[32], tweak[16], c[32], w[352];
    kern_witness_asura_ctx_t ctx;
    target_list_t targets;
    size_t i, written;

    for (i = 0; i < 32; i++) {
        m[i]   = (uint8_t)(0x19U + i * 3U);
        key[i] = (uint8_t)(0x53U + i * 7U);
    }
    for (i = 0; i < 16; i++) {
        tweak[i] = (uint8_t)(0x97U + i * 11U);
    }
    memset(c, 0, sizeof(c));
    memset(w, 0, sizeof(w));
    ctx.fn = fn;
    ctx.c = c;
    ctx.w = w;
    ctx.m = m;
    ctx.key = key;
    ctx.tweak = tweak;
    written = capture_areion_pq_frame_and_reg_residue(cb_kern_witness_asura, &ctx, res);
    AREION_PQ_MSAN_UNPOISON(c, sizeof(c));
    AREION_PQ_MSAN_UNPOISON(w, sizeof(w));
    targets_init(&targets);
    targets_add_bytes(&targets, m, sizeof(m));
    targets_add_bytes(&targets, key, sizeof(key));
    targets_add_bytes(&targets, tweak, sizeof(tweak));
    targets_add_bytes(&targets, c, sizeof(c));
    targets_add_bytes(&targets, w, 160U);
    assert_no_leak(tier_name, name, written, res, &targets);
}

typedef void (*kern_gf128_mul_fn)(uint8_t out[16], const uint8_t a[16], const uint8_t b[16]);

typedef struct {
    kern_gf128_mul_fn fn;
    uint8_t *out;
    const uint8_t *a;
    const uint8_t *b;
} kern_gf128_mul_ctx_t;

static void cb_kern_gf128_mul(const void *p) {
    const kern_gf128_mul_ctx_t *ctx = (const kern_gf128_mul_ctx_t *)p;
    ctx->fn(ctx->out, ctx->a, ctx->b);
}

static void run_kern_gf128_mul(
    const char *tier_name, const char *name, kern_gf128_mul_fn fn,
    uint64_t res[AREION_PQ_TOTAL_WORDS]) {
    AREION_PQ_ALIGN64 uint8_t a[16], b[16], out[16];
    kern_gf128_mul_ctx_t ctx;
    target_list_t targets;
    size_t i, written;

    for (i = 0; i < 16; i++) {
        a[i] = (uint8_t)(0x23U + i * 9U);
        b[i] = (uint8_t)(0x49U + i * 11U);
    }
    memset(out, 0, sizeof(out));
    ctx.fn = fn;
    ctx.out = out;
    ctx.a = a;
    ctx.b = b;
    written = capture_areion_pq_frame_and_reg_residue(cb_kern_gf128_mul, &ctx, res);
    AREION_PQ_MSAN_UNPOISON(out, sizeof(out));
    targets_init(&targets);
    targets_add_bytes(&targets, a, sizeof(a));
    targets_add_bytes(&targets, b, sizeof(b));
    targets_add_bytes(&targets, out, sizeof(out));
    assert_no_leak(tier_name, name, written, res, &targets);
}

typedef void (*kern_polymac_fn)(
    uint8_t acc[16], const uint8_t *a, const uint8_t *b, size_t count, const uint8_t chi[16]);

typedef struct {
    kern_polymac_fn fn;
    uint8_t *acc;
    const uint8_t *a;
    const uint8_t *b;
    size_t count;
    const uint8_t *chi;
} kern_polymac_ctx_t;

static void cb_kern_polymac(const void *p) {
    const kern_polymac_ctx_t *ctx = (const kern_polymac_ctx_t *)p;
    ctx->fn(ctx->acc, ctx->a, ctx->b, ctx->count, ctx->chi);
}

static void run_kern_polymac(
    const char *tier_name, const char *name, kern_polymac_fn fn,
    uint64_t res[AREION_PQ_TOTAL_WORDS]) {
    AREION_PQ_ALIGN64 uint8_t a[64], b[64], chi[16], acc[16];
    kern_polymac_ctx_t ctx;
    target_list_t targets;
    size_t i, written;

    for (i = 0; i < 64; i++) {
        a[i] = (uint8_t)(0x17U + i * 5U);
        b[i] = (uint8_t)(0x89U + i * 7U);
    }
    for (i = 0; i < 16; i++) {
        chi[i] = (uint8_t)(0xC1U + i * 3U);
        acc[i] = 0U;
    }
    ctx.fn = fn;
    ctx.acc = acc;
    ctx.a = a;
    ctx.b = b;
    ctx.count = 4U;
    ctx.chi = chi;
    written = capture_areion_pq_frame_and_reg_residue(cb_kern_polymac, &ctx, res);
    AREION_PQ_MSAN_UNPOISON(acc, sizeof(acc));
    targets_init(&targets);
    targets_add_bytes(&targets, a, sizeof(a));
    targets_add_bytes(&targets, b, sizeof(b));
    targets_add_bytes(&targets, chi, sizeof(chi));
    targets_add_bytes(&targets, acc, sizeof(acc));
    assert_no_leak(tier_name, name, written, res, &targets);
}

typedef void (*kern_vole_fn)(uint8_t *dst, const uint8_t *src, size_t len);

typedef struct {
    kern_vole_fn fn;
    uint8_t *dst;
    const uint8_t *src;
    size_t len;
} kern_vole_ctx_t;

static void cb_kern_vole(const void *p) {
    const kern_vole_ctx_t *ctx = (const kern_vole_ctx_t *)p;
    ctx->fn(ctx->dst, ctx->src, ctx->len);
}

static void run_kern_vole(
    const char *tier_name, const char *name, kern_vole_fn fn,
    uint64_t res[AREION_PQ_TOTAL_WORDS]) {
    AREION_PQ_ALIGN64 uint8_t src[135], dst[135];
    kern_vole_ctx_t ctx;
    target_list_t targets;
    size_t i, written;

    for (i = 0; i < sizeof(src); i++) {
        src[i] = (uint8_t)(0x3BU + i * 13U);
        dst[i] = (uint8_t)(0x6DU + i * 17U);
    }
    ctx.fn = fn;
    ctx.dst = dst;
    ctx.src = src;
    ctx.len = sizeof(src);
    written = capture_areion_pq_frame_and_reg_residue(cb_kern_vole, &ctx, res);
    AREION_PQ_MSAN_UNPOISON(dst, sizeof(dst));
    targets_init(&targets);
    targets_add_bytes(&targets, src, 128U);
    targets_add_bytes(&targets, dst, 128U);
    assert_no_leak(tier_name, name, written, res, &targets);
}

static void test_direct_asm_kernels(uint64_t res[AREION_PQ_TOTAL_WORDS]) {
#if defined(__x86_64__) || defined(_M_X64)
    if (areion_pq_tier_supported(AREION_PQ_TIER_AESNI)) {
        run_kern_witness("aesni", "areion_pq_extract_witness256_aesni",
                         areion_pq_extract_witness256_aesni, res);
        run_kern_witness_asura("aesni", "areion_pq_extract_witness_asura256_aesni",
                               areion_pq_extract_witness_asura256_aesni, res);
        run_kern_vole("aesni", "areion_pq_vole_xor_row_sse2",
                      areion_pq_vole_xor_row_sse2, res);
    }
    if (areion_pq_tier_supported(AREION_PQ_TIER_VEX)) {
        run_kern_witness("vex", "areion_pq_extract_witness256_vex",
                         areion_pq_extract_witness256_vex, res);
        run_kern_witness_asura("vex", "areion_pq_extract_witness_asura256_vex",
                               areion_pq_extract_witness_asura256_vex, res);
    }
    if (areion_pq_has_pclmul()) {
        run_kern_gf128_mul("aesni", "areion_pq_gf128_mul_pclmul",
                           areion_pq_gf128_mul_pclmul, res);
        run_kern_polymac("aesni", "areion_pq_gf128_polymac_pclmul",
                         areion_pq_gf128_polymac_pclmul, res);
    }
    if (areion_pq_has_vpclmul()) {
        run_kern_gf128_mul("vex", "areion_pq_gf128_mul_vpclmul",
                           areion_pq_gf128_mul_vpclmul, res);
        run_kern_polymac("vex", "areion_pq_gf128_polymac_vpclmul",
                         areion_pq_gf128_polymac_vpclmul, res);
    }
    if (areion_pq_tier_supported(AREION_PQ_TIER_VAESAVX2)) {
        run_kern_vole("vaesavx2", "areion_pq_vole_xor_row_avx2",
                      areion_pq_vole_xor_row_avx2, res);
    }
    if (areion_pq_tier_supported(AREION_PQ_TIER_AVX512)) {
        run_kern_vole("avx512", "areion_pq_vole_xor_row_avx512",
                      areion_pq_vole_xor_row_avx512, res);
    }
#elif defined(__aarch64__) || defined(_M_ARM64)
    if (areion_pq_tier_supported(AREION_PQ_TIER_ARM64)) {
        run_kern_witness("arm64", "areion_pq_extract_witness256_arm64",
                         areion_pq_extract_witness256_arm64, res);
        run_kern_witness_asura("arm64", "areion_pq_extract_witness_asura256_arm64",
                               areion_pq_extract_witness_asura256_arm64, res);
        run_kern_vole("arm64", "areion_pq_vole_xor_row_neon",
                      areion_pq_vole_xor_row_neon, res);
    }
    if (areion_pq_has_pmull()) {
        run_kern_gf128_mul("arm64", "areion_pq_gf128_mul_pmull",
                           areion_pq_gf128_mul_pmull, res);
        run_kern_polymac("arm64", "areion_pq_gf128_polymac_pmull",
                         areion_pq_gf128_polymac_pmull, res);
    }
#endif
    printf("direct $0-frame assembly kernels ... OK\n");
}
#endif /* AREION_PQ_HAS_ASM_TEST_HELPERS */

/* =========================================================================
 * 4. Public API Secret-Residue Scans Across All Supported Tiers
 * ========================================================================= */

typedef struct {
    uint8_t secret[128];
} public_api_ctx_t;

static void cb_public_witness(const void *p) {
    const public_api_ctx_t *ctx = (const public_api_ctx_t *)p;
    uint8_t c[32];
    uint8_t w256[AREION_PQ_WITNESS256_SIZE];
    uint8_t wem[AREION_PQ_WITNESS_EM2_256_SIZE];
    uint8_t wasura[AREION_PQ_WITNESS_ASURA256_SIZE];
    uint8_t w_zero[AREION_PQ_WITNESS_EM2_256_SIZE];
    int ok;

    memset(w_zero, 0, sizeof(w_zero));
    areion_pq_extract_witness256(c, w256, ctx->secret, ctx->secret + 32, ctx->secret + 64);
    ok = areion_pq_verify_witness256(ctx->secret, c, ctx->secret + 32, ctx->secret + 64, w256);
    if (ok != 1) {
        g_zeroize_failures++;
    }
    ok = areion_pq_verify_witness256(ctx->secret, c, ctx->secret + 32, ctx->secret + 64, w_zero);
    if (ok != 0) {
        g_zeroize_failures++;
    }
    areion_pq_extract_witness256_p2(c, w256, ctx->secret, ctx->secret + 32, ctx->secret + 64);
    ok = areion_pq_verify_witness256_p2(ctx->secret, c, ctx->secret + 32, ctx->secret + 64, w256);
    if (ok != 1) {
        g_zeroize_failures++;
    }
    ok = areion_pq_verify_witness256_p2(ctx->secret, c, ctx->secret + 32, ctx->secret + 64, w_zero);
    if (ok != 0) {
        g_zeroize_failures++;
    }
    areion_pq_extract_witness_em2_256(c, wem, ctx->secret, ctx->secret + 32, ctx->secret + 64);
    ok = areion_pq_verify_witness_em2_256(ctx->secret, c, ctx->secret + 32, ctx->secret + 64, wem);
    if (ok != 1) {
        g_zeroize_failures++;
    }
    ok = areion_pq_verify_witness_em2_256(ctx->secret, c, ctx->secret + 32, ctx->secret + 64, w_zero);
    if (ok != 0) {
        g_zeroize_failures++;
    }
    areion_pq_extract_witness_asura256(c, wasura, ctx->secret, ctx->secret + 32, ctx->secret + 64);
    ok = areion_pq_verify_witness_asura256(ctx->secret, c, ctx->secret + 32, ctx->secret + 64, wasura);
    if (ok != 1) {
        g_zeroize_failures++;
    }
    ok = areion_pq_verify_witness_asura256(ctx->secret, c, ctx->secret + 32, ctx->secret + 64, w_zero);
    if (ok != 0) {
        g_zeroize_failures++;
    }

    areion_pq_zeroize(c, sizeof(c));
    areion_pq_zeroize(w256, sizeof(w256));
    areion_pq_zeroize(wem, sizeof(wem));
    areion_pq_zeroize(wasura, sizeof(wasura));
}

static void cb_public_kdf_aead_hpke(const void *p) {
    const public_api_ctx_t *ctx = (const public_api_ctx_t *)p;
    static const uint8_t aad[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    static const uint8_t nonce[32] = {0};
    static const uint8_t adrs4[4][32] = {{0}, {1}, {2}, {3}};
    static const char context_str[] = "areion-pq-zeroize";
    static const char info_str[] = "hpke-info";
    uint8_t okm[128];
    uint8_t pt[144];
    uint8_t ct[144];
    uint8_t dec[144];
    uint8_t tag[32];
    uint8_t dem64[64];
    uint8_t bn32[32];
    uint8_t m4_16[4][16];
    uint8_t m4_32[4][32];
    uint8_t out4_16[4][16];
    uint8_t out4_32[4][32];
    int ok;

    memset(pt, 0x42, sizeof(pt));
    memcpy(m4_16, ctx->secret, sizeof(m4_16));
    memcpy(m4_32, ctx->secret, sizeof(m4_32));
    areion_pq_kdf_expand(okm, sizeof(okm), ctx->secret, 32,
                         (const uint8_t *)context_str, sizeof(context_str) - 1U);
    areion_pq_tem2_siv_encrypt(ct, tag, ctx->secret, nonce, aad, sizeof(aad), pt, sizeof(pt));
    ok = areion_pq_tem2_siv_decrypt(dec, ctx->secret, nonce, aad, sizeof(aad), ct, sizeof(ct), tag);
    (void)ok;

    areion_pq_hpke_seal_det(ct, tag, ctx->secret,
                            (const uint8_t *)info_str, sizeof(info_str) - 1U,
                            0ULL, aad, sizeof(aad), pt, sizeof(pt));
    ok = areion_pq_hpke_open_det(dec, ctx->secret,
                                 (const uint8_t *)info_str, sizeof(info_str) - 1U,
                                 0ULL, aad, sizeof(aad), ct, sizeof(ct), tag);
    (void)ok;

    areion_pq_asura_siv_encrypt(ct, tag, ctx->secret, nonce, aad, sizeof(aad), pt, 19U);
    ok = areion_pq_asura_siv_decrypt(dec, ctx->secret, nonce, aad, sizeof(aad), ct, 19U, tag);
    (void)ok;
    areion_pq_asura_siv_encrypt(ct, tag, ctx->secret, nonce, aad, sizeof(aad), pt, sizeof(pt));
    ok = areion_pq_asura_siv_decrypt(dec, ctx->secret, nonce, aad, sizeof(aad), ct, sizeof(ct), tag);
    (void)ok;

    areion_pq_hpke_asura_derive_keys(dem64, bn32, ctx->secret,
                                     (const uint8_t *)info_str, sizeof(info_str) - 1U);
    areion_pq_hpke_asura_seal_det(ct, tag, ctx->secret,
                                  (const uint8_t *)info_str, sizeof(info_str) - 1U,
                                  0ULL, aad, sizeof(aad), pt, sizeof(pt));
    ok = areion_pq_hpke_asura_open_det(dec, ctx->secret,
                                       (const uint8_t *)info_str, sizeof(info_str) - 1U,
                                       0ULL, aad, sizeof(aad), ct, sizeof(ct), tag);
    (void)ok;

    areion_pq_slh_f_asura128(out4_16[0], ctx->secret, adrs4[0], ctx->secret + 16);
    areion_pq_slh_f_asura128x4(out4_16, ctx->secret, adrs4, m4_16);
    areion_pq_slh_f_asura256(out4_32[0], ctx->secret, adrs4[0], ctx->secret + 32);
    areion_pq_slh_f_asura256x4(out4_32, ctx->secret, adrs4, m4_32);

    areion_pq_gf128_polymac(out4_16[0], ctx->secret, ctx->secret + 64, 4U, ctx->secret + 48);
    areion_pq_slh_prf128(out4_16[0], ctx->secret, adrs4[0]);
    areion_pq_slh_prf256(out4_32[0], ctx->secret, adrs4[0]);
    areion_pq_slh_prf256x4(out4_32, ctx->secret, adrs4);
    areion_pq_slh_f128(out4_16[0], ctx->secret, ctx->secret + 64, adrs4[0], ctx->secret + 16);
    areion_pq_slh_f256(out4_32[0], ctx->secret + 64, adrs4[0], ctx->secret + 32);
    areion_pq_slh_f_tem256(out4_32[0], ctx->secret + 64, adrs4[0], ctx->secret + 32);
    areion_pq_slh_h128(out4_16[0], ctx->secret, ctx->secret + 64, adrs4[0], ctx->secret + 16, ctx->secret + 32);
    areion_pq_slh_h256(out4_32[0], ctx->secret + 64, adrs4[0], ctx->secret, ctx->secret + 32);
    areion_pq_slh_tl128(out4_16[0], ctx->secret + 64, adrs4[0], (const uint8_t *)m4_16, 4U);
    areion_pq_slh_tl256(out4_32[0], ctx->secret + 64, adrs4[0], (const uint8_t *)m4_32, 4U);

    areion_pq_zeroize(okm, sizeof(okm));
    areion_pq_zeroize(pt, sizeof(pt));
    areion_pq_zeroize(ct, sizeof(ct));
    areion_pq_zeroize(dec, sizeof(dec));
    areion_pq_zeroize(tag, sizeof(tag));
    areion_pq_zeroize(dem64, sizeof(dem64));
    areion_pq_zeroize(bn32, sizeof(bn32));
    areion_pq_zeroize(m4_16, sizeof(m4_16));
    areion_pq_zeroize(m4_32, sizeof(m4_32));
    areion_pq_zeroize(out4_16, sizeof(out4_16));
    areion_pq_zeroize(out4_32, sizeof(out4_32));
}

static void cb_public_keygen(const void *p) {
    const public_api_ctx_t *ctx = (const public_api_ctx_t *)p;
    uint8_t f_pk[AREION_PQ_FAEST256_PUBLIC_KEY_SIZE];
    uint8_t f_sk[AREION_PQ_FAEST256_SECRET_KEY_SIZE];
    uint8_t s_pk[AREION_PQ_SLHDSA128_PUBLIC_KEY_SIZE];
    uint8_t s_sk[AREION_PQ_SLHDSA128_SECRET_KEY_SIZE];

    areion_pq_faest_keygen128f(f_pk, f_sk, ctx->secret);
    areion_pq_faest_asura_keygen128f(f_pk, f_sk, ctx->secret);
    areion_pq_faest_asura_keygen256f(f_pk, f_sk, ctx->secret);
    areion_pq_slhdsa_keygen128f(s_pk, s_sk, ctx->secret);
    areion_pq_slhdsa_asura_keygen128f(s_pk, s_sk, ctx->secret);

    areion_pq_zeroize(f_pk, sizeof(f_pk));
    areion_pq_zeroize(f_sk, sizeof(f_sk));
    areion_pq_zeroize(s_pk, sizeof(s_pk));
    areion_pq_zeroize(s_sk, sizeof(s_sk));
}

static void test_public_api_across_tiers(uint64_t res[AREION_PQ_TOTAL_WORDS]) {
    static const char *const tiers[] = {
        "purec", "aesni", "vex", "vaesavx2", "avx512", "arm64"
    };
    public_api_ctx_t ctx;
    target_list_t targets, witness_targets;
    uint8_t c256[32], c256_p2[32], cem[32], casura[32];
    uint8_t w256[AREION_PQ_WITNESS256_SIZE], w256_p2[AREION_PQ_WITNESS256_SIZE];
    uint8_t wem[AREION_PQ_WITNESS_EM2_256_SIZE];
    uint8_t wasura[AREION_PQ_WITNESS_ASURA256_SIZE];
    size_t i, t;

    for (i = 0; i < sizeof(ctx.secret); i++) {
        ctx.secret[i] = (uint8_t)(((i * 29U + 17U) & 0x7FU) | 0x80U);
    }
    areion_pq_extract_witness256(c256, w256, ctx.secret, ctx.secret + 32, ctx.secret + 64);
    areion_pq_extract_witness256_p2(c256_p2, w256_p2, ctx.secret, ctx.secret + 32, ctx.secret + 64);
    areion_pq_extract_witness_em2_256(cem, wem, ctx.secret, ctx.secret + 32, ctx.secret + 64);
    areion_pq_extract_witness_asura256(casura, wasura, ctx.secret, ctx.secret + 32, ctx.secret + 64);

    targets_init(&targets);
    targets_add_bytes(&targets, ctx.secret, sizeof(ctx.secret));

    witness_targets = targets;
    targets_add_bytes(&witness_targets, c256, sizeof(c256));
    targets_add_bytes(&witness_targets, c256_p2, sizeof(c256_p2));
    targets_add_bytes(&witness_targets, cem, sizeof(cem));
    targets_add_bytes(&witness_targets, casura, sizeof(casura));
    targets_add_bytes(&witness_targets, w256, sizeof(w256));
    targets_add_bytes(&witness_targets, w256_p2, sizeof(w256_p2));
    targets_add_bytes(&witness_targets, wem, sizeof(wem));
    targets_add_bytes(&witness_targets, wasura, sizeof(wasura));

    for (t = 0; t < sizeof(tiers) / sizeof(tiers[0]); t++) {
        size_t written;
        if (areion_pq_set_tier(tiers[t]) != 0) {
            continue;
        }

        written = capture_areion_pq_frame_and_reg_residue(cb_public_witness, &ctx, res);
        assert_no_leak(tiers[t], "public_witness_ops", written, res, &witness_targets);

        written = capture_areion_pq_frame_and_reg_residue(cb_public_kdf_aead_hpke, &ctx, res);
        assert_no_leak(tiers[t], "public_kdf_aead_hpke_ops", written, res, &targets);

        written = capture_areion_pq_frame_and_reg_residue(cb_public_keygen, &ctx, res);
        assert_no_leak(tiers[t], "public_keygen_ops", written, res, &targets);
    }

    (void)areion_pq_set_tier("auto");
    areion_pq_zeroize(c256, sizeof(c256));
    areion_pq_zeroize(c256_p2, sizeof(c256_p2));
    areion_pq_zeroize(cem, sizeof(cem));
    areion_pq_zeroize(casura, sizeof(casura));
    areion_pq_zeroize(w256, sizeof(w256));
    areion_pq_zeroize(w256_p2, sizeof(w256_p2));
    areion_pq_zeroize(wem, sizeof(wem));
    areion_pq_zeroize(wasura, sizeof(wasura));
    areion_pq_zeroize(&ctx, sizeof(ctx));
    printf("public API secret-residue scan across all supported tiers ... OK\n");
}

/* =========================================================================
 * 4b. 512 KiB Deep-Stack Signature Residue Verification (FAEST & SLH-DSA)
 * ========================================================================= */

#define AREION_PQ_DEEP_RESIDUE_WINDOW (512UL * 1024UL)
#define AREION_PQ_DEEP_STACK_WORDS    (AREION_PQ_DEEP_RESIDUE_WINDOW / 8UL)

#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
static AREION_PQ_NOINLINE uintptr_t seed_or_read_deep_stack_window(
    int read_mode, uint64_t *out) {
    volatile uint64_t window[AREION_PQ_DEEP_STACK_WORDS];
    volatile uintptr_t addr = (uintptr_t)&window[0];
    size_t i;
    if (read_mode == 0) {
        for (i = 0; i < AREION_PQ_DEEP_STACK_WORDS; i++) {
            window[i] = AREION_PQ_RESIDUE_SENTINEL;
        }
    } else {
#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__aarch64__))
        {
            volatile unsigned long vg_args[6];
            unsigned long vg_res = 0UL;
            vg_args[0] = 0x4d430002UL;
            vg_args[1] = (unsigned long)addr;
            vg_args[2] = (unsigned long)sizeof(window);
            vg_args[3] = 0UL;
            vg_args[4] = 0UL;
            vg_args[5] = 0UL;
#if defined(__x86_64__)
            __asm__ __volatile__(
                "rolq $3,  %%rdi ; rolq $13, %%rdi\n\t"
                "rolq $61, %%rdi ; rolq $51, %%rdi\n\t"
                "xchgq %%rbx, %%rbx"
                : "=d"(vg_res)
                : "a"(&vg_args[0]), "0"(0UL)
                : "cc", "memory");
#else
            __asm__ __volatile__(
                "mov x3, %1\n\t"
                "mov x4, %2\n\t"
                "ror x12, x12, #3  ; ror x12, x12, #13\n\t"
                "ror x12, x12, #51 ; ror x12, x12, #61\n\t"
                "orr x10, x10, x10\n\t"
                "mov %0, x3"
                : "=r"(vg_res)
                : "r"(0UL), "r"(&vg_args[0])
                : "cc", "memory", "x3", "x4");
#endif
            (void)vg_res;
        }
#endif
        for (i = 0; i < AREION_PQ_DEEP_STACK_WORDS; i++) {
            out[i] = window[i];
        }
    }
    areion_pq_compiler_barrier();
    return addr;
}

static AREION_PQ_NOINLINE uint64_t areion_pq_deep_call(
    areion_pq_probe_cb_t fn, const void *ctx, size_t idx) {
    volatile uint64_t pad[AREION_PQ_RESIDUE_PAD_WORDS];
    volatile size_t vidx = idx;
    pad[vidx % AREION_PQ_RESIDUE_PAD_WORDS] = 1ULL;
    pad[(vidx + 7U) % AREION_PQ_RESIDUE_PAD_WORDS] = 2ULL;
    fn(ctx);
    return pad[(vidx + 7U) % AREION_PQ_RESIDUE_PAD_WORDS];
}

static AREION_PQ_NOINLINE size_t capture_areion_pq_deep_stack_residue(
    areion_pq_probe_cb_t fn, const void *ctx, uint64_t *dst) {
    uintptr_t a0 = seed_or_read_deep_stack_window(0, dst);
    uintptr_t a1;
    size_t i, written = 0;
    g_areion_pq_sink = areion_pq_deep_call(fn, ctx, 0U);
    a1 = seed_or_read_deep_stack_window(1, dst);
    if (a0 != a1) {
        (void)fprintf(stderr, "FAIL: deep stack window address mismatch (0x%llx != 0x%llx)\n",
                      (unsigned long long)a0, (unsigned long long)a1);
        g_zeroize_failures++;
    }
    for (i = 0; i < AREION_PQ_DEEP_STACK_WORDS; i++) {
        if (dst[i] != AREION_PQ_RESIDUE_SENTINEL) {
            written++;
        }
    }
    return written;
}

static bool scan_for_areion_pq_deep_words(
    const uint64_t *window, const target_list_t *targets,
    uint64_t *leaked_word, size_t *leaked_off) {
    size_t i, j;
    for (i = 0; i < AREION_PQ_DEEP_STACK_WORDS; i++) {
        uint64_t w = window[i];
        if (w == 0ULL || w == AREION_PQ_RESIDUE_SENTINEL) {
            continue;
        }
        for (j = 0; j < targets->count; j++) {
            uint64_t t = targets->words[j];
            if (t != 0ULL && w == t) {
                *leaked_word = t;
                *leaked_off = i * 8U;
                return true;
            }
        }
    }
    return false;
}

static AREION_PQ_NOINLINE void leaky_deep_areion_pq_frame(uint64_t secret) {
    volatile uint64_t frame[25600];
    frame[25000] = secret;
    frame[25001] = secret;
    g_areion_pq_sink = frame[25000];
}

static void cb_neg_deep_stack(const void *p) {
    const uint64_t *s = (const uint64_t *)p;
    leaky_deep_areion_pq_frame(*s);
}

typedef struct {
    uint8_t pat[16];
    uint8_t tag[16];
} neg_qs_wire_ctx_t;

static AREION_PQ_NOINLINE void populate_leaky_qs_wires(
    volatile areion_pq_qs_byte_wire_t *wires, volatile uint8_t *pad, const neg_qs_wire_ctx_t *c) {
    size_t k;
    pad[0] = 1U;
    pad[95999] = 2U;
    for (k = 0U; k < 16U; k++) {
        wires[k].val = c->pat[k];
        wires[3].tag[5][k] = c->tag[k];
    }
}

static AREION_PQ_NOINLINE void leaky_deep_qs_wire_frame(const neg_qs_wire_ctx_t *c) {
    volatile uint8_t pad[96000];
    volatile areion_pq_qs_byte_wire_t wires[16];
    populate_leaky_qs_wires(wires, pad, c);
    g_areion_pq_sink = (uint64_t)wires[0].val ^ (uint64_t)wires[3].tag[5][0] ^ (uint64_t)pad[0];
}

static void cb_neg_deep_qs_wire(const void *p) {
    leaky_deep_qs_wire_frame((const neg_qs_wire_ctx_t *)p);
}

#define ASURA_TEST_STRIDED_PAT_MAX 26U
#define ASURA_TEST_VOLE_TAG_MAX    64U

typedef struct {
    uint8_t salt[32];
    uint8_t val_pats[ASURA_TEST_STRIDED_PAT_MAX][16];
    size_t num_val_pats;
    uint8_t vole_tags[ASURA_TEST_VOLE_TAG_MAX][16];
    size_t num_vole_tags;
} asura_qs_wire_targets_t;

static bool is_nontrivial_tag16(const uint8_t tag[16]) {
    size_t i;
    bool all_zero = true;
    bool all_5a = true;
    for (i = 0U; i < 16U; i++) {
        if (tag[i] != 0x00U) {
            all_zero = false;
        }
        if (tag[i] != 0x5AU) {
            all_5a = false;
        }
    }
    return !all_zero && !all_5a;
}

static bool scan_for_strided_qs_vals(
    const uint64_t *window, const asura_qs_wire_targets_t *qt,
    size_t *pat_idx_out, size_t *byte_off_out) {
    const uint8_t *raw = (const uint8_t *)window;
    const size_t raw_len = AREION_PQ_DEEP_STACK_WORDS * sizeof(uint64_t);
    const size_t stride = sizeof(areion_pq_qs_byte_wire_t);
    const size_t span = 15U * stride;
    size_t off, p, k;

    for (off = 0U; off + span < raw_len; off++) {
        uint8_t b0 = raw[off];
        uint8_t b1 = raw[off + stride];
        if ((b0 == 0x5AU && b1 == 0x5AU) || (b0 == 0x00U && b1 == 0x00U)) {
            continue;
        }
        for (p = 0U; p < qt->num_val_pats; p++) {
            const uint8_t *pat = qt->val_pats[p];
            bool match = true;
            if (b0 != pat[0] || b1 != pat[1]) {
                continue;
            }
            for (k = 2U; k < 16U; k++) {
                if (raw[off + k * stride] != pat[k]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                *pat_idx_out = p;
                *byte_off_out = off;
                return true;
            }
        }
    }
    return false;
}

static bool scan_for_unaligned_vole_tags(
    const uint64_t *window, const asura_qs_wire_targets_t *qt,
    size_t *tag_idx_out, size_t *byte_off_out) {
    const uint8_t *raw = (const uint8_t *)window;
    const size_t raw_len = AREION_PQ_DEEP_STACK_WORDS * sizeof(uint64_t);
    size_t off, t;

    for (off = 0U; off + 16U <= raw_len; off++) {
        uint8_t b0 = raw[off];
        uint8_t b1 = raw[off + 1U];
        if ((b0 == 0x5AU && b1 == 0x5AU) || (b0 == 0x00U && b1 == 0x00U)) {
            continue;
        }
        for (t = 0U; t < qt->num_vole_tags; t++) {
            const uint8_t *tag = qt->vole_tags[t];
            if (b0 == tag[0] && b1 == tag[1] && memcmp(&raw[off], tag, 16U) == 0) {
                *tag_idx_out = t;
                *byte_off_out = off;
                return true;
            }
        }
    }
    return false;
}

static void derive_asura_qs_wire_targets(
    const char *root_dom, size_t root_dom_len,
    uint32_t lambda, uint32_t k_bytes, uint32_t l_ext, uint32_t tau,
    const uint8_t *sk, const uint8_t *c_pub,
    const uint8_t *msg, size_t msg_len, const uint8_t *opt_rand,
    target_list_t *word_targets, asura_qs_wire_targets_t *qt) {
    typedef struct {
        uint8_t root_buf[32 + 32 * 32];
        uint8_t salt[32];
        uint8_t cur_nodes[256 * 32];
        uint8_t row_j[416];
        uint8_t com_j[32];
        uint8_t c0[32], c1[32];
        uint8_t q_key_rows[128][32];
        areion_pq_qs_byte_wire_t k_wires[32];
        areion_pq_qs_byte_wire_t next_wires[32];
    } qs_derive_ws_t;

    qs_derive_ws_t *ws = (qs_derive_ws_t *)calloc(1U, sizeof(qs_derive_ws_t));
    areion_pq_iov_t seed_iov[4];
    uint32_t bit_off = 0U, t, lvl, rev, j, b;
    size_t bi, bit, tb, s;

    memset(qt, 0, sizeof(*qt));
    if (ws == NULL) {
        (void)fprintf(stderr, "FAIL: out of memory in derive_asura_qs_wire_targets\n");
        g_zeroize_failures++;
        return;
    }

    seed_iov[0].ptr = sk;
    seed_iov[0].len = 2U * (size_t)k_bytes;
    seed_iov[1].ptr = c_pub;
    seed_iov[1].len = 32U;
    seed_iov[2].ptr = opt_rand;
    seed_iov[2].len = (size_t)lambda;
    seed_iov[3].ptr = msg;
    seed_iov[3].len = msg_len;
    areion_pq_kdf_expand_iov(
        seed_iov, 4U,
        (const uint8_t *)root_dom, root_dom_len,
        ws->root_buf, 32U + (size_t)tau * (size_t)lambda);
    memcpy(ws->salt, ws->root_buf, 32U);
    memcpy(qt->salt, ws->salt, 32U);

    for (t = 0U; t < tau && bit_off < 128U; t++) {
        const uint32_t dt = 8U;
        const uint32_t nt = 1U << dt;
        memcpy(ws->cur_nodes, &ws->root_buf[32U + t * lambda], (size_t)lambda);
        for (lvl = 0U; lvl < dt; lvl++) {
            uint32_t num_nodes = 1U << lvl;
            for (rev = num_nodes; rev > 0U; rev--) {
                uint32_t idx = rev - 1U;
                areion_pq_faest_expand_node(
                    lambda, ws->salt, t, lvl, idx,
                    &ws->cur_nodes[(size_t)idx * (size_t)lambda],
                    ws->c0, ws->c1);
                memcpy(&ws->cur_nodes[(size_t)(2U * idx) * (size_t)lambda], ws->c0, (size_t)lambda);
                memcpy(&ws->cur_nodes[(size_t)(2U * idx + 1U) * (size_t)lambda], ws->c1, (size_t)lambda);
            }
        }
        for (j = 0U; j < nt; j++) {
            areion_pq_faest_expand_leaf(
                lambda, l_ext, ws->salt, t, j,
                &ws->cur_nodes[(size_t)j * (size_t)lambda],
                ws->row_j, ws->com_j);
            for (b = 0U; b < dt && (bit_off + b) < 128U; b++) {
                if (((j >> b) & 1U) != 0U) {
                    for (bi = 0U; bi < (size_t)k_bytes; bi++) {
                        ws->q_key_rows[bit_off + b][bi] ^= ws->row_j[bi];
                    }
                }
            }
        }
        bit_off += dt;
    }

    for (bi = 0U; bi < (size_t)k_bytes; bi++) {
        ws->k_wires[bi].val = sk[bi];
        for (bit = 0U; bit < 8U; bit++) {
            uint8_t tag[16];
            memset(tag, 0, sizeof(tag));
            for (tb = 0U; tb < 128U; tb++) {
                if ((((uint32_t)ws->q_key_rows[tb][bi] >> bit) & 1U) != 0U) {
                    tag[tb >> 3U] |= (uint8_t)(1U << (tb & 7U));
                }
            }
            memcpy(ws->k_wires[bi].tag[bit], tag, 16U);
        }
    }
    if (k_bytes == 16U) {
        for (bi = 0U; bi < 16U; bi++) {
            memcpy(&ws->k_wires[16U + bi], &ws->k_wires[(bi + 5U) & 15U], sizeof(ws->k_wires[0]));
        }
    }

    for (s = 0U; s < 13U; s++) {
        uint8_t rk_s[32];
        for (bi = 0U; bi < 32U; bi++) {
            rk_s[bi] = ws->k_wires[bi].val;
        }
        memcpy(qt->val_pats[qt->num_val_pats++], &rk_s[0], 16U);
        memcpy(qt->val_pats[qt->num_val_pats++], &rk_s[16], 16U);
        targets_add_bytes(word_targets, rk_s, sizeof(rk_s));

        if (s == 0U || s == 1U || s == 2U || s == 5U || s == 8U || s == 11U || s == 12U) {
            for (bi = 0U; bi < 32U && qt->num_vole_tags < ASURA_TEST_VOLE_TAG_MAX; bi += 3U) {
                const uint8_t *cand = ws->k_wires[bi].tag[(s + bi) & 7U];
                if (is_nontrivial_tag16(cand)) {
                    memcpy(qt->vole_tags[qt->num_vole_tags++], cand, 16U);
                }
            }
        }
        if (s < 12U) {
            const uint8_t *idx0 = asuraConsts[8];
            const uint8_t *idx1 = asuraConsts[9];
            for (bi = 0U; bi < 16U; bi++) {
                areion_pq_qs_xtime_byte_wire(&ws->next_wires[bi], &ws->k_wires[idx0[bi]]);
                areion_pq_qs_xtime_byte_wire(&ws->next_wires[16U + bi], &ws->k_wires[idx1[bi]]);
            }
            memcpy(ws->k_wires, ws->next_wires, sizeof(ws->k_wires));
        }
        areion_pq_zeroize(rk_s, sizeof(rk_s));
    }

    areion_pq_zeroize(ws, sizeof(*ws));
    free(ws);
}
#endif

typedef struct {
    uint8_t sig128[AREION_PQ_FAEST128F_SIG_SIZE];
    uint8_t sig_em2[AREION_PQ_FAEST_EM2_256F_SIG_SIZE];
    uint8_t sig_slh[AREION_PQ_SLHDSA128F_SIG_SIZE];
    uint8_t sig_asura128[AREION_PQ_FAEST_ASURA128F_SIG_SIZE];
    uint8_t sig_asura256[AREION_PQ_FAEST_ASURA256F_SIG_SIZE];
    uint8_t sig_slh_asura[AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE];
} deep_sig_out_t;

typedef struct {
    uint8_t sk128[AREION_PQ_FAEST128_SK_SIZE];
    uint8_t opt16[16];
    uint8_t sk_em2[AREION_PQ_FAEST256_SK_SIZE];
    uint8_t opt32[32];
    uint8_t sk_slh[AREION_PQ_SLHDSA128_SK_SIZE];
    uint8_t sk_asura128[AREION_PQ_FAEST_ASURA128_SK_SIZE];
    uint8_t sk_asura256[AREION_PQ_FAEST_ASURA256_SK_SIZE];
    uint8_t sk_slh_asura[AREION_PQ_SLHDSA_ASURA128_SK_SIZE];
    uint8_t msg[40];
    deep_sig_out_t *out;
} deep_sig_ctx_t;

static void cb_deep_faest128f(const void *p) {
    const deep_sig_ctx_t *ctx = (const deep_sig_ctx_t *)p;
    areion_pq_faest_sign128f(ctx->out->sig128, ctx->sk128, ctx->msg, sizeof(ctx->msg), ctx->opt16);
}

static void cb_deep_faest_em2_256f(const void *p) {
    const deep_sig_ctx_t *ctx = (const deep_sig_ctx_t *)p;
    areion_pq_faest_em2_sign256f(ctx->out->sig_em2, ctx->sk_em2, ctx->msg, sizeof(ctx->msg), ctx->opt32);
}

static void cb_deep_slhdsa128f(const void *p) {
    const deep_sig_ctx_t *ctx = (const deep_sig_ctx_t *)p;
    areion_pq_slhdsa_sign128f(ctx->out->sig_slh, ctx->sk_slh, ctx->msg, sizeof(ctx->msg), ctx->opt16);
}

static void cb_deep_faest_asura128f(const void *p) {
    const deep_sig_ctx_t *ctx = (const deep_sig_ctx_t *)p;
    areion_pq_faest_asura_sign128f(ctx->out->sig_asura128, ctx->sk_asura128, ctx->msg, sizeof(ctx->msg), ctx->opt16);
}

static void cb_deep_faest_asura256f(const void *p) {
    const deep_sig_ctx_t *ctx = (const deep_sig_ctx_t *)p;
    areion_pq_faest_asura_sign256f(ctx->out->sig_asura256, ctx->sk_asura256, ctx->msg, sizeof(ctx->msg), ctx->opt32);
}

static void cb_deep_slhdsa_asura128f(const void *p) {
    const deep_sig_ctx_t *ctx = (const deep_sig_ctx_t *)p;
    areion_pq_slhdsa_asura_sign128f(ctx->out->sig_slh_asura, ctx->sk_slh_asura, ctx->msg, sizeof(ctx->msg), ctx->opt16);
}

static void test_deep_signature_zeroization(uint64_t res[AREION_PQ_TOTAL_WORDS]) {
    uint64_t *deep_res = (uint64_t *)calloc(AREION_PQ_DEEP_STACK_WORDS, sizeof(uint64_t));
    deep_sig_ctx_t *ctx = (deep_sig_ctx_t *)calloc(1U, sizeof(deep_sig_ctx_t));
    deep_sig_out_t *sig_out = (deep_sig_out_t *)calloc(1U, sizeof(deep_sig_out_t));
    uint8_t seed128[32], pk128[AREION_PQ_FAEST128_PK_SIZE];
    uint8_t seed256[64], pk256[AREION_PQ_FAEST256_PK_SIZE];
    uint8_t seed_slh[48], pk_slh[AREION_PQ_SLHDSA128_PK_SIZE];
    uint8_t kpub_slh[64], ksk_slh[64];
    uint8_t k32[32], k2[32], c_dummy[32], w256[288], w_em2[576], w_asura[352];
    target_list_t t_faest128, t_faest_em2, t_slh128;
    target_list_t t_faest_asura128, t_faest_asura256, t_slh_asura128;
#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
    asura_qs_wire_targets_t qt_asura128, qt_asura256;
#endif
    const char *tiers[2];
    size_t num_tiers = 0U, i, t;
    const char *orig_tier;

    if (deep_res == NULL || ctx == NULL || sig_out == NULL) {
        (void)fprintf(stderr, "FAIL: out of memory in test_deep_signature_zeroization\n");
        g_zeroize_failures++;
        free(deep_res);
        free(ctx);
        free(sig_out);
        return;
    }
    ctx->out = sig_out;

#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
    {
        const uint64_t canary = 0xCAFEBABE2468ACE1ULL;
        target_list_t neg_t;
        uint64_t leaked = 0;
        size_t off = 0;
        size_t written = capture_areion_pq_deep_stack_residue(cb_neg_deep_stack, &canary, deep_res);
        targets_init(&neg_t);
        neg_t.words[neg_t.count++] = canary;
        if (written == 0 || !scan_for_areion_pq_deep_words(deep_res, &neg_t, &leaked, &off)) {
            (void)fprintf(stderr, "FAIL: NegativeControl_DeepStack did not detect 200 KiB stack canary\n");
            g_zeroize_failures++;
        } else {
            printf("NegativeControl_DeepStack ... OK (caught 0x%016llx at deep offset %u)\n",
                   (unsigned long long)leaked, (unsigned)off);
        }
    }
    {
        neg_qs_wire_ctx_t qneg;
        asura_qs_wire_targets_t neg_qt;
        size_t idx_found = 0U, off_val = 0U, off_tag = 0U;
        size_t written;
        memset(&neg_qt, 0, sizeof(neg_qt));
        for (i = 0; i < 16U; i++) {
            qneg.pat[i] = (uint8_t)(0xA3U + i * 13U);
            qneg.tag[i] = (uint8_t)(0x3CU ^ (uint8_t)(i * 19U + 7U));
        }
        memcpy(neg_qt.val_pats[0], qneg.pat, 16U);
        neg_qt.num_val_pats = 1U;
        memcpy(neg_qt.vole_tags[0], qneg.tag, 16U);
        neg_qt.num_vole_tags = 1U;
        written = capture_areion_pq_deep_stack_residue(cb_neg_deep_qs_wire, &qneg, deep_res);
        if (written == 0 ||
            !scan_for_strided_qs_vals(deep_res, &neg_qt, &idx_found, &off_val) ||
            !scan_for_unaligned_vole_tags(deep_res, &neg_qt, &idx_found, &off_tag)) {
            (void)fprintf(stderr, "FAIL: NegativeControl_DeepQuickSilverWire missed strided .val or unaligned .tag\n");
            g_zeroize_failures++;
        } else {
            printf("NegativeControl_DeepQuickSilverWire ... OK (caught strided .val at %u, VOLE .tag at %u [mod8=%u])\n",
                   (unsigned)off_val, (unsigned)off_tag, (unsigned)(off_tag & 7U));
        }
    }
#endif

    for (i = 0; i < sizeof(seed128); i++) seed128[i] = (uint8_t)(0x31U + i * 5U);
    for (i = 0; i < sizeof(seed256); i++) seed256[i] = (uint8_t)(0x43U + i * 3U);
    for (i = 0; i < sizeof(seed_slh); i++) seed_slh[i] = (uint8_t)(0x57U + i * 7U);
    for (i = 0; i < sizeof(ctx->opt16); i++) ctx->opt16[i] = (uint8_t)(0x91U + i * 7U);
    for (i = 0; i < sizeof(ctx->opt32); i++) ctx->opt32[i] = (uint8_t)(0xA7U + i * 5U);
    for (i = 0; i < sizeof(ctx->msg); i++) ctx->msg[i] = (uint8_t)(0x11U + i);

    areion_pq_faest_keygen128f(pk128, ctx->sk128, seed128);
    {
        uint8_t p_seed[32], k128[128], z64[64], tm[64], t_pub[32], m_pub[32];
        memset(z64, 0, sizeof(z64));
        memcpy(&k32[0], &ctx->sk128[0], 16U);
        memcpy(&k32[16], &ctx->sk128[0], 16U);
        memcpy(&p_seed[0], &ctx->sk128[16], 16U);
        memcpy(&p_seed[16], &ctx->sk128[16], 16U);
        memcpy(&k128[0], p_seed, 32U);
        memcpy(&k128[32], p_seed, 32U);
        memcpy(&k128[64], p_seed, 32U);
        memcpy(&k128[96], p_seed, 32U);
        areion_soem512(tm, k128, z64);
        memcpy(t_pub, &tm[0], 32U);
        memcpy(m_pub, &tm[32], 32U);
        t_pub[0] |= 0x02U;
        t_pub[16] |= 0x02U;
        areion_pq_mul_ortho256(k2, t_pub, k32);
        areion_pq_extract_witness256(c_dummy, w256, m_pub, k32, k2);
        if (memcmp(c_dummy, &ctx->sk128[32], 32U) != 0) {
            (void)fprintf(stderr, "FAIL: FAEST-128f target witness derivation mismatch\n");
            g_zeroize_failures++;
        }
        targets_init(&t_faest128);
        targets_add_bytes(&t_faest128, seed128, 16U);
        targets_add_bytes(&t_faest128, k32, 32U);
        targets_add_bytes(&t_faest128, k2, 32U);
        targets_add_bytes(&t_faest128, w256, sizeof(w256));
        areion_pq_zeroize(p_seed, sizeof(p_seed));
        areion_pq_zeroize(k128, sizeof(k128));
        areion_pq_zeroize(tm, sizeof(tm));
        areion_pq_zeroize(t_pub, sizeof(t_pub));
        areion_pq_zeroize(m_pub, sizeof(m_pub));
    }

    areion_pq_faest_em2_keygen256f(pk256, ctx->sk_em2, seed256);
    {
        uint8_t k128[128], z64[64], tm[64], m_pub2[32], k2_em[32], c_dummy2[32];
        memset(z64, 0, sizeof(z64));
        memcpy(&k128[0], &ctx->sk_em2[32], 32U);
        memcpy(&k128[32], &ctx->sk_em2[32], 32U);
        memcpy(&k128[64], &ctx->sk_em2[32], 32U);
        memcpy(&k128[96], &ctx->sk_em2[32], 32U);
        areion_soem512(tm, k128, z64);
        memcpy(m_pub2, &tm[32], 32U);
        areion_pq_ortho_sigma256(k2_em, ctx->sk_em2);
        memset(c_dummy2, 0, sizeof(c_dummy2));
        areion_pq_extract_witness_em2_256(c_dummy2, w_em2, m_pub2, ctx->sk_em2, k2_em);
        if (memcmp(c_dummy2, &ctx->sk_em2[64], 32U) != 0) {
            (void)fprintf(stderr, "FAIL: FAEST-EM2-256f target witness derivation mismatch\n");
            g_zeroize_failures++;
        }
        targets_init(&t_faest_em2);
        targets_add_bytes(&t_faest_em2, seed256, 32U);
        targets_add_bytes(&t_faest_em2, k2_em, 32U);
        targets_add_bytes(&t_faest_em2, w_em2, sizeof(w_em2));
        areion_pq_zeroize(k128, sizeof(k128));
        areion_pq_zeroize(tm, sizeof(tm));
        areion_pq_zeroize(m_pub2, sizeof(m_pub2));
        areion_pq_zeroize(k2_em, sizeof(k2_em));
        areion_pq_zeroize(c_dummy2, sizeof(c_dummy2));
    }

    areion_pq_slhdsa_keygen128f(pk_slh, ctx->sk_slh, seed_slh);
    areion_pq_slh_expand_seed128(kpub_slh, ksk_slh, &seed_slh[32], &seed_slh[0]);
    targets_init(&t_slh128);
    targets_add_bytes(&t_slh128, seed_slh, 32U);
    targets_add_bytes(&t_slh128, ksk_slh, 64U);

    areion_pq_faest_asura_keygen128f(pk128, ctx->sk_asura128, seed128);
    {
        static const uint8_t twk0[16] = {
            'F', 'A', 'E', 'S', 'T', '-', 'A', 'S', 'U', 'R', 'A', '-', 'T', 'W', 'K', '0'
        };
        static const uint8_t msg1[16] = {
            'F', 'A', 'E', 'S', 'T', '-', 'A', 'S', 'U', 'R', 'A', '-', 'M', 'S', 'G', '1'
        };
        uint8_t p_seed[32], t_full[32], tweak16[16], m_pub[32];
        size_t j;
        memcpy(&k32[0], &ctx->sk_asura128[0], 16U);
        for (j = 0U; j < 16U; j++) {
            k32[16U + j] = ctx->sk_asura128[(j + 5U) & 15U];
        }
        memcpy(&p_seed[0], &ctx->sk_asura128[16], 16U);
        memcpy(&p_seed[16], &ctx->sk_asura128[16], 16U);
        areion_asura_encrypt_otf(t_full, p_seed, p_seed, twk0);
        for (j = 0U; j < 16U; j++) {
            tweak16[j] = (uint8_t)(t_full[j] ^ p_seed[j]);
        }
        areion_asura_encrypt_otf(m_pub, p_seed, p_seed, msg1);
        for (j = 0U; j < 32U; j++) {
            m_pub[j] ^= p_seed[j];
        }
        areion_pq_extract_witness_asura256(c_dummy, w_asura, m_pub, k32, tweak16);
        if (memcmp(c_dummy, &ctx->sk_asura128[32], 32U) != 0) {
            (void)fprintf(stderr, "FAIL: FAEST-ASURA-128f target witness derivation mismatch\n");
            g_zeroize_failures++;
        }
        targets_init(&t_faest_asura128);
        targets_add_bytes(&t_faest_asura128, seed128, 16U);
        targets_add_bytes(&t_faest_asura128, k32, 32U);
        targets_add_bytes(&t_faest_asura128, w_asura, sizeof(w_asura));
#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
        derive_asura_qs_wire_targets(
            "FAEST-ASURA-128F-ROOT", 21U,
            16U, 16U, 384U, 16U,
            ctx->sk_asura128, c_dummy, ctx->msg, sizeof(ctx->msg), ctx->opt16,
            &t_faest_asura128, &qt_asura128);
#endif
        areion_pq_zeroize(p_seed, sizeof(p_seed));
        areion_pq_zeroize(t_full, sizeof(t_full));
        areion_pq_zeroize(tweak16, sizeof(tweak16));
        areion_pq_zeroize(m_pub, sizeof(m_pub));
    }

    areion_pq_faest_asura_keygen256f(pk256, ctx->sk_asura256, seed256);
    {
        static const uint8_t twk0[16] = {
            'F', 'A', 'E', 'S', 'T', '-', 'A', 'S', 'U', 'R', 'A', '-', 'T', 'W', 'K', '0'
        };
        static const uint8_t msg1[16] = {
            'F', 'A', 'E', 'S', 'T', '-', 'A', 'S', 'U', 'R', 'A', '-', 'M', 'S', 'G', '1'
        };
        uint8_t p_seed[32], t_full[32], tweak16[16], m_pub[32];
        size_t j;
        memcpy(p_seed, &ctx->sk_asura256[32], 32U);
        areion_asura_encrypt_otf(t_full, p_seed, p_seed, twk0);
        for (j = 0U; j < 16U; j++) {
            tweak16[j] = (uint8_t)(t_full[j] ^ p_seed[j]);
        }
        areion_asura_encrypt_otf(m_pub, p_seed, p_seed, msg1);
        for (j = 0U; j < 32U; j++) {
            m_pub[j] ^= p_seed[j];
        }
        areion_pq_extract_witness_asura256(c_dummy, w_asura, m_pub, ctx->sk_asura256, tweak16);
        if (memcmp(c_dummy, &ctx->sk_asura256[64], 32U) != 0) {
            (void)fprintf(stderr, "FAIL: FAEST-ASURA-256f target witness derivation mismatch\n");
            g_zeroize_failures++;
        }
        targets_init(&t_faest_asura256);
        targets_add_bytes(&t_faest_asura256, seed256, 32U);
        targets_add_bytes(&t_faest_asura256, w_asura, sizeof(w_asura));
#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
        derive_asura_qs_wire_targets(
            "FAEST-ASURA-256F-ROOT", 21U,
            32U, 32U, 416U, 32U,
            ctx->sk_asura256, c_dummy, ctx->msg, sizeof(ctx->msg), ctx->opt32,
            &t_faest_asura256, &qt_asura256);
#endif
        areion_pq_zeroize(p_seed, sizeof(p_seed));
        areion_pq_zeroize(t_full, sizeof(t_full));
        areion_pq_zeroize(tweak16, sizeof(tweak16));
        areion_pq_zeroize(m_pub, sizeof(m_pub));
    }

    areion_pq_slhdsa_asura_keygen128f(pk_slh, ctx->sk_slh_asura, seed_slh);
    t_slh_asura128 = t_slh128;

    (void)areion_pq_set_tier("auto");
    orig_tier = areion_pq_tier();
    tiers[num_tiers++] = "purec";
    if (strcmp(orig_tier, "purec") != 0) {
        tiers[num_tiers++] = orig_tier;
    }

    for (t = 0; t < num_tiers; t++) {
        size_t written;
        if (areion_pq_set_tier(tiers[t]) != 0) {
            continue;
        }
#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
        {
            uint64_t word = 0;
            size_t off = 0;
            written = capture_areion_pq_deep_stack_residue(cb_deep_faest128f, ctx, deep_res);
            if (written == 0 || scan_for_areion_pq_deep_words(deep_res, &t_faest128, &word, &off)) {
                (void)fprintf(stderr, "FAIL [%s] faest_sign128f deep stack residue (written=%zu word=0x%016llx off=%zu)\n",
                              tiers[t], written, (unsigned long long)word, off);
                g_zeroize_failures++;
            }
            written = capture_areion_pq_deep_stack_residue(cb_deep_faest_em2_256f, ctx, deep_res);
            if (written == 0 || scan_for_areion_pq_deep_words(deep_res, &t_faest_em2, &word, &off)) {
                (void)fprintf(stderr, "FAIL [%s] faest_em2_sign256f deep stack residue (written=%zu word=0x%016llx off=%zu)\n",
                              tiers[t], written, (unsigned long long)word, off);
                g_zeroize_failures++;
            }
            written = capture_areion_pq_deep_stack_residue(cb_deep_slhdsa128f, ctx, deep_res);
            if (written == 0 || scan_for_areion_pq_deep_words(deep_res, &t_slh128, &word, &off)) {
                (void)fprintf(stderr, "FAIL [%s] slhdsa_sign128f deep stack residue (written=%zu word=0x%016llx off=%zu)\n",
                              tiers[t], written, (unsigned long long)word, off);
                g_zeroize_failures++;
            }
            written = capture_areion_pq_deep_stack_residue(cb_deep_faest_asura128f, ctx, deep_res);
            if (written == 0 || scan_for_areion_pq_deep_words(deep_res, &t_faest_asura128, &word, &off)) {
                (void)fprintf(stderr, "FAIL [%s] faest_asura_sign128f deep stack residue (written=%zu word=0x%016llx off=%zu)\n",
                              tiers[t], written, (unsigned long long)word, off);
                g_zeroize_failures++;
            }
            {
                size_t idx_found = 0U, byte_off = 0U;
                if (qt_asura128.num_vole_tags == 0U ||
                    memcmp(ctx->out->sig_asura128, qt_asura128.salt, 32U) != 0) {
                    (void)fprintf(stderr, "FAIL [%s] faest_asura_sign128f target VOLE salt/tag derivation mismatch\n",
                                  tiers[t]);
                    g_zeroize_failures++;
                }
                if (scan_for_strided_qs_vals(deep_res, &qt_asura128, &idx_found, &byte_off)) {
                    (void)fprintf(stderr, "FAIL [%s] faest_asura_sign128f leaked strided QuickSilver .val pattern #%zu at byte offset %zu\n",
                                  tiers[t], idx_found, byte_off);
                    g_zeroize_failures++;
                }
                if (scan_for_unaligned_vole_tags(deep_res, &qt_asura128, &idx_found, &byte_off)) {
                    (void)fprintf(stderr, "FAIL [%s] faest_asura_sign128f leaked QuickSilver VOLE .tag #%zu at byte offset %zu\n",
                                  tiers[t], idx_found, byte_off);
                    g_zeroize_failures++;
                }
            }
            written = capture_areion_pq_deep_stack_residue(cb_deep_faest_asura256f, ctx, deep_res);
            if (written == 0 || scan_for_areion_pq_deep_words(deep_res, &t_faest_asura256, &word, &off)) {
                (void)fprintf(stderr, "FAIL [%s] faest_asura_sign256f deep stack residue (written=%zu word=0x%016llx off=%zu)\n",
                              tiers[t], written, (unsigned long long)word, off);
                g_zeroize_failures++;
            }
            {
                size_t idx_found = 0U, byte_off = 0U;
                if (qt_asura256.num_vole_tags == 0U ||
                    memcmp(ctx->out->sig_asura256, qt_asura256.salt, 32U) != 0) {
                    (void)fprintf(stderr, "FAIL [%s] faest_asura_sign256f target VOLE salt/tag derivation mismatch\n",
                                  tiers[t]);
                    g_zeroize_failures++;
                }
                if (scan_for_strided_qs_vals(deep_res, &qt_asura256, &idx_found, &byte_off)) {
                    (void)fprintf(stderr, "FAIL [%s] faest_asura_sign256f leaked strided QuickSilver .val pattern #%zu at byte offset %zu\n",
                                  tiers[t], idx_found, byte_off);
                    g_zeroize_failures++;
                }
                if (scan_for_unaligned_vole_tags(deep_res, &qt_asura256, &idx_found, &byte_off)) {
                    (void)fprintf(stderr, "FAIL [%s] faest_asura_sign256f leaked QuickSilver VOLE .tag #%zu at byte offset %zu\n",
                                  tiers[t], idx_found, byte_off);
                    g_zeroize_failures++;
                }
            }
            written = capture_areion_pq_deep_stack_residue(cb_deep_slhdsa_asura128f, ctx, deep_res);
            if (written == 0 || scan_for_areion_pq_deep_words(deep_res, &t_slh_asura128, &word, &off)) {
                (void)fprintf(stderr, "FAIL [%s] slhdsa_asura_sign128f deep stack residue (written=%zu word=0x%016llx off=%zu)\n",
                              tiers[t], written, (unsigned long long)word, off);
                g_zeroize_failures++;
            }
        }
#endif
        written = capture_areion_pq_frame_and_reg_residue(cb_deep_faest128f, ctx, res);
        assert_no_leak(tiers[t], "faest_sign128f_regs", written, res, &t_faest128);
        written = capture_areion_pq_frame_and_reg_residue(cb_deep_faest_em2_256f, ctx, res);
        assert_no_leak(tiers[t], "faest_em2_sign256f_regs", written, res, &t_faest_em2);
        written = capture_areion_pq_frame_and_reg_residue(cb_deep_slhdsa128f, ctx, res);
        assert_no_leak(tiers[t], "slhdsa_sign128f_regs", written, res, &t_slh128);
        written = capture_areion_pq_frame_and_reg_residue(cb_deep_faest_asura128f, ctx, res);
        assert_no_leak(tiers[t], "faest_asura_sign128f_regs", written, res, &t_faest_asura128);
        written = capture_areion_pq_frame_and_reg_residue(cb_deep_faest_asura256f, ctx, res);
        assert_no_leak(tiers[t], "faest_asura_sign256f_regs", written, res, &t_faest_asura256);
        written = capture_areion_pq_frame_and_reg_residue(cb_deep_slhdsa_asura128f, ctx, res);
        assert_no_leak(tiers[t], "slhdsa_asura_sign128f_regs", written, res, &t_slh_asura128);
    }

    (void)areion_pq_set_tier("auto");
    areion_pq_zeroize(sig_out, sizeof(*sig_out));
    areion_pq_zeroize(ctx, sizeof(*ctx));
    areion_pq_zeroize(seed128, sizeof(seed128));
    areion_pq_zeroize(seed256, sizeof(seed256));
    areion_pq_zeroize(seed_slh, sizeof(seed_slh));
    areion_pq_zeroize(k32, sizeof(k32));
    areion_pq_zeroize(k2, sizeof(k2));
    areion_pq_zeroize(ksk_slh, sizeof(ksk_slh));
    areion_pq_zeroize(w256, sizeof(w256));
    areion_pq_zeroize(w_em2, sizeof(w_em2));
    areion_pq_zeroize(w_asura, sizeof(w_asura));
#if !AREION_PQ_SANITIZER_NO_STACK_PROBE
    areion_pq_zeroize(&qt_asura128, sizeof(qt_asura128));
    areion_pq_zeroize(&qt_asura256, sizeof(qt_asura256));
#endif
    free(deep_res);
    free(sig_out);
    free(ctx);
    printf("512 KiB deep-stack signature zeroization (FAEST & SLH-DSA) ... OK\n");
}

/* =========================================================================
 * 5. Failed-Authentication Output Buffer Zeroization
 * ========================================================================= */

static void test_failed_decrypt_zeroization(void) {
    uint8_t key[AREION_PQ_TEM2_SIV_KEY_SIZE];
    uint8_t nonce[AREION_PQ_TEM2_SIV_NONCE_SIZE];
    uint8_t aad[16];
    uint8_t pt[100];
    uint8_t ct[100];
    uint8_t dec[100];
    uint8_t tag[AREION_PQ_TEM2_SIV_TAG_SIZE];
    static const uint8_t info[4] = {'i', 'n', 'f', 'o'};
    size_t i;

    for (i = 0; i < sizeof(key); i++) key[i] = (uint8_t)(i + 1u);
    for (i = 0; i < sizeof(nonce); i++) nonce[i] = (uint8_t)(i + 0x20u);
    for (i = 0; i < sizeof(aad); i++) aad[i] = (uint8_t)(i + 0x40u);
    for (i = 0; i < sizeof(pt); i++) pt[i] = (uint8_t)(i ^ 0x55u);

    areion_pq_tem2_siv_encrypt(ct, tag, key, nonce, aad, sizeof(aad), pt, sizeof(pt));
    tag[0] ^= 0x01u;
    memset(dec, 0xAA, sizeof(dec));
    if (areion_pq_tem2_siv_decrypt(dec, key, nonce, aad, sizeof(aad), ct, sizeof(ct), tag) != 0) {
        (void)fprintf(stderr, "FAIL: tem2_siv_decrypt succeeded with forged tag\n");
        g_zeroize_failures++;
        return;
    }
    for (i = 0; i < sizeof(dec); i++) {
        if (dec[i] != 0x00u) {
            (void)fprintf(stderr, "FAIL: tem2_siv_decrypt did not zeroize plaintext[%zu] on auth failure\n", i);
            g_zeroize_failures++;
            return;
        }
    }

    areion_pq_hpke_seal_det(ct, tag, key, info, sizeof(info), 7ULL, aad, sizeof(aad), pt, sizeof(pt));
    tag[31] ^= 0x80u;
    memset(dec, 0xBB, sizeof(dec));
    if (areion_pq_hpke_open_det(dec, key, info, sizeof(info), 7ULL, aad, sizeof(aad), ct, sizeof(ct), tag) != 0) {
        (void)fprintf(stderr, "FAIL: hpke_open_det succeeded with forged tag\n");
        g_zeroize_failures++;
        return;
    }
    for (i = 0; i < sizeof(dec); i++) {
        if (dec[i] != 0x00u) {
            (void)fprintf(stderr, "FAIL: hpke_open_det did not zeroize plaintext[%zu] on auth failure\n", i);
            g_zeroize_failures++;
            return;
        }
    }

    areion_pq_asura_siv_encrypt(ct, tag, key, nonce, aad, sizeof(aad), pt, 19U);
    tag[0] ^= 0x02u;
    memset(dec, 0xCC, 19U);
    if (areion_pq_asura_siv_decrypt(dec, key, nonce, aad, sizeof(aad), ct, 19U, tag) != 0) {
        (void)fprintf(stderr, "FAIL: asura_siv_decrypt (short) succeeded with forged tag\n");
        g_zeroize_failures++;
        return;
    }
    for (i = 0; i < 19U; i++) {
        if (dec[i] != 0x00u) {
            (void)fprintf(stderr, "FAIL: asura_siv_decrypt (short) did not zeroize plaintext[%zu]\n", i);
            g_zeroize_failures++;
            return;
        }
    }

    areion_pq_asura_siv_encrypt(ct, tag, key, nonce, aad, sizeof(aad), pt, sizeof(pt));
    tag[5] ^= 0x04u;
    memset(dec, 0xDD, sizeof(dec));
    if (areion_pq_asura_siv_decrypt(dec, key, nonce, aad, sizeof(aad), ct, sizeof(ct), tag) != 0) {
        (void)fprintf(stderr, "FAIL: asura_siv_decrypt succeeded with forged tag\n");
        g_zeroize_failures++;
        return;
    }
    for (i = 0; i < sizeof(dec); i++) {
        if (dec[i] != 0x00u) {
            (void)fprintf(stderr, "FAIL: asura_siv_decrypt did not zeroize plaintext[%zu] on auth failure\n", i);
            g_zeroize_failures++;
            return;
        }
    }

    areion_pq_hpke_asura_seal_det(ct, tag, key, info, sizeof(info), 9ULL, aad, sizeof(aad), pt, sizeof(pt));
    tag[31] ^= 0x80u;
    memset(dec, 0xEE, sizeof(dec));
    if (areion_pq_hpke_asura_open_det(dec, key, info, sizeof(info), 9ULL, aad, sizeof(aad), ct, sizeof(ct), tag) != 0) {
        (void)fprintf(stderr, "FAIL: hpke_asura_open_det succeeded with forged tag\n");
        g_zeroize_failures++;
        return;
    }
    for (i = 0; i < sizeof(dec); i++) {
        if (dec[i] != 0x00u) {
            (void)fprintf(stderr, "FAIL: hpke_asura_open_det did not zeroize plaintext[%zu] on auth failure\n", i);
            g_zeroize_failures++;
            return;
        }
    }

    areion_pq_zeroize(key, sizeof(key));
    printf("failed-authentication output buffer zeroization ... OK\n");
}

/* =========================================================================
 * 6. Valgrind/Memcheck Timecop Constant-Time Taint Checks
 * ========================================================================= */

static void test_timecop_taint(void) {
    static const char *const tc_tiers[] = { "purec", "auto" };
    static uint8_t tc_sig[AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE];
    uint8_t secret[128];
    uint8_t c[32];
    uint8_t w[AREION_PQ_WITNESS256_SIZE];
    uint8_t w_em2[AREION_PQ_WITNESS_EM2_256_SIZE];
    uint8_t w_asura[AREION_PQ_WITNESS_ASURA256_SIZE];
    uint8_t nonce[32] = {0};
    uint8_t aad[16] = {1, 2, 3, 4};
    uint8_t pt[145] = {0};
    uint8_t ct[145];
    uint8_t dec[145];
    uint8_t tag[32];
    uint8_t faest_pk[AREION_PQ_FAEST_ASURA128_PK_SIZE];
    uint8_t faest_sk[AREION_PQ_FAEST_ASURA128_SK_SIZE];
    uint8_t slh_pk[AREION_PQ_SLHDSA_ASURA128_PK_SIZE];
    uint8_t slh_sk[AREION_PQ_SLHDSA_ASURA128_SK_SIZE];
    uint8_t opt16[16];
    int ok;
    size_t i, t;

    for (t = 0; t < sizeof(tc_tiers) / sizeof(tc_tiers[0]); t++) {
        (void)areion_pq_set_tier(tc_tiers[t]);
        for (i = 0; i < sizeof(secret); i++) {
            secret[i] = (uint8_t)(i * 7u + 3u);
        }
        for (i = 0; i < sizeof(opt16); i++) {
            opt16[i] = (uint8_t)(i * 11u + 5u);
        }
        areion_pq_faest_asura_keygen128f(faest_pk, faest_sk, secret);
        areion_pq_slhdsa_asura_keygen128f(slh_pk, slh_sk, secret);

        TIMECOP_POISON(secret, sizeof(secret));
        TIMECOP_POISON(pt, sizeof(pt));

        areion_pq_extract_witness256(c, w, secret, secret + 32, secret + 64);
        TIMECOP_UNPOISON(c, sizeof(c));
        ok = areion_pq_verify_witness256(secret, c, secret + 32, secret + 64, w);
        TIMECOP_UNPOISON(&ok, sizeof(ok));
        if (ok != 1) {
            TIMECOP_UNPOISON(secret, sizeof(secret));
            TIMECOP_UNPOISON(pt, sizeof(pt));
            TIMECOP_UNPOISON(w, sizeof(w));
            (void)fprintf(stderr, "FAIL: timecop verify_witness256 failed\n");
            g_zeroize_failures++;
            return;
        }

        areion_pq_extract_witness_em2_256(c, w_em2, secret, secret + 32, secret + 64);
        TIMECOP_UNPOISON(c, sizeof(c));
        ok = areion_pq_verify_witness_em2_256(secret, c, secret + 32, secret + 64, w_em2);
        TIMECOP_UNPOISON(&ok, sizeof(ok));
        if (ok != 1) {
            TIMECOP_UNPOISON(secret, sizeof(secret));
            TIMECOP_UNPOISON(pt, sizeof(pt));
            TIMECOP_UNPOISON(w, sizeof(w));
            TIMECOP_UNPOISON(w_em2, sizeof(w_em2));
            (void)fprintf(stderr, "FAIL: timecop verify_witness_em2_256 failed\n");
            g_zeroize_failures++;
            return;
        }

        areion_pq_extract_witness_asura256(c, w_asura, secret, secret + 32, secret + 64);
        TIMECOP_UNPOISON(c, sizeof(c));
        ok = areion_pq_verify_witness_asura256(secret, c, secret + 32, secret + 64, w_asura);
        TIMECOP_UNPOISON(&ok, sizeof(ok));
        if (ok != 1) {
            TIMECOP_UNPOISON(secret, sizeof(secret));
            TIMECOP_UNPOISON(pt, sizeof(pt));
            TIMECOP_UNPOISON(w, sizeof(w));
            TIMECOP_UNPOISON(w_em2, sizeof(w_em2));
            TIMECOP_UNPOISON(w_asura, sizeof(w_asura));
            (void)fprintf(stderr, "FAIL: timecop verify_witness_asura256 failed\n");
            g_zeroize_failures++;
            return;
        }

        areion_pq_tem2_siv_encrypt(ct, tag, secret, nonce, aad, sizeof(aad), pt, 64U);
        ok = areion_pq_tem2_siv_decrypt(dec, secret, nonce, aad, sizeof(aad), ct, 64U, tag);
        TIMECOP_UNPOISON(&ok, sizeof(ok));
        if (ok != 1) {
            TIMECOP_UNPOISON(secret, sizeof(secret));
            TIMECOP_UNPOISON(pt, sizeof(pt));
            TIMECOP_UNPOISON(ct, sizeof(ct));
            TIMECOP_UNPOISON(dec, sizeof(dec));
            TIMECOP_UNPOISON(tag, sizeof(tag));
            TIMECOP_UNPOISON(w, sizeof(w));
            TIMECOP_UNPOISON(w_em2, sizeof(w_em2));
            TIMECOP_UNPOISON(w_asura, sizeof(w_asura));
            (void)fprintf(stderr, "FAIL: timecop tem2_siv_decrypt failed\n");
            g_zeroize_failures++;
            return;
        }

        areion_pq_asura_siv_encrypt(ct, tag, secret, nonce, aad, sizeof(aad), pt, 19U);
        ok = areion_pq_asura_siv_decrypt(dec, secret, nonce, aad, sizeof(aad), ct, 19U, tag);
        TIMECOP_UNPOISON(&ok, sizeof(ok));
        if (ok != 1) {
            TIMECOP_UNPOISON(secret, sizeof(secret));
            TIMECOP_UNPOISON(pt, sizeof(pt));
            TIMECOP_UNPOISON(ct, sizeof(ct));
            TIMECOP_UNPOISON(dec, sizeof(dec));
            TIMECOP_UNPOISON(tag, sizeof(tag));
            TIMECOP_UNPOISON(w, sizeof(w));
            TIMECOP_UNPOISON(w_em2, sizeof(w_em2));
            TIMECOP_UNPOISON(w_asura, sizeof(w_asura));
            (void)fprintf(stderr, "FAIL: timecop asura_siv_decrypt (short) failed\n");
            g_zeroize_failures++;
            return;
        }

        areion_pq_asura_siv_encrypt(ct, tag, secret, nonce, aad, sizeof(aad), pt, sizeof(pt));
        ok = areion_pq_asura_siv_decrypt(dec, secret, nonce, aad, sizeof(aad), ct, sizeof(ct), tag);
        TIMECOP_UNPOISON(&ok, sizeof(ok));
        TIMECOP_UNPOISON(secret, sizeof(secret));
        TIMECOP_UNPOISON(pt, sizeof(pt));
        TIMECOP_UNPOISON(ct, sizeof(ct));
        TIMECOP_UNPOISON(dec, sizeof(dec));
        TIMECOP_UNPOISON(tag, sizeof(tag));
        TIMECOP_UNPOISON(w, sizeof(w));
        TIMECOP_UNPOISON(w_em2, sizeof(w_em2));
        TIMECOP_UNPOISON(w_asura, sizeof(w_asura));

        if (ok != 1) {
            (void)fprintf(stderr, "FAIL: timecop asura_siv_decrypt failed\n");
            g_zeroize_failures++;
            return;
        }

        /* FAEST-ASURA signing with secret key sk[0..15], ignored tail sk[32..63], and opt_rand poisoned */
        TIMECOP_POISON(&faest_sk[0], 16U);
        TIMECOP_POISON(&faest_sk[32], 32U);
        TIMECOP_POISON(opt16, sizeof(opt16));
        areion_pq_faest_asura_sign128f(tc_sig, faest_sk, aad, sizeof(aad), opt16);
        TIMECOP_UNPOISON(&faest_sk[0], 16U);
        TIMECOP_UNPOISON(&faest_sk[32], 32U);
        TIMECOP_UNPOISON(opt16, sizeof(opt16));
        TIMECOP_UNPOISON(tc_sig, AREION_PQ_FAEST_ASURA128F_SIG_SIZE);
        if (areion_pq_faest_asura_verify128f(faest_pk, aad, sizeof(aad), tc_sig) != 1) {
            (void)fprintf(stderr, "FAIL: timecop faest_asura_sign128f verify failed\n");
            g_zeroize_failures++;
            return;
        }

        /* SLH-DSA-ASURA signing with secret key sk[0..31] (SK.seed || SK.prf) and opt_rand poisoned */
        TIMECOP_POISON(&slh_sk[0], 32U);
        TIMECOP_POISON(opt16, sizeof(opt16));
        areion_pq_slhdsa_asura_sign128f(tc_sig, slh_sk, aad, sizeof(aad), opt16);
        TIMECOP_UNPOISON(&slh_sk[0], 32U);
        TIMECOP_UNPOISON(opt16, sizeof(opt16));
        TIMECOP_UNPOISON(tc_sig, AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE);
        if (areion_pq_slhdsa_asura_verify128f(slh_pk, aad, sizeof(aad), tc_sig) != 1) {
            (void)fprintf(stderr, "FAIL: timecop slhdsa_asura_sign128f verify failed\n");
            g_zeroize_failures++;
            return;
        }
    }

    (void)areion_pq_set_tier("auto");
    areion_pq_zeroize(secret, sizeof(secret));
    areion_pq_zeroize(w, sizeof(w));
    areion_pq_zeroize(w_em2, sizeof(w_em2));
    areion_pq_zeroize(w_asura, sizeof(w_asura));
    areion_pq_zeroize(faest_sk, sizeof(faest_sk));
    areion_pq_zeroize(slh_sk, sizeof(slh_sk));
    areion_pq_zeroize(opt16, sizeof(opt16));
    areion_pq_zeroize(tc_sig, sizeof(tc_sig));
    printf("Timecop constant-time secret-taint verification ... OK\n");
}

int main(void) {
    uint64_t *res = (uint64_t *)calloc(AREION_PQ_TOTAL_WORDS, sizeof(uint64_t));
    if (res == NULL) {
        (void)fprintf(stderr, "FAIL: out of memory allocating residue buffer\n");
        return 1;
    }

    printf("=== areion-pq-c zeroize & register-hygiene suite (active tier: %s) ===\n",
           areion_pq_tier());

    test_zeroize_primitive();
    test_negative_controls(res);
#if AREION_PQ_HAS_ASM_TEST_HELPERS
    test_direct_asm_kernels(res);
#endif
    test_public_api_across_tiers(res);
    test_deep_signature_zeroization(res);
    test_failed_decrypt_zeroization();
    test_timecop_taint();

    free(res);

    if (g_zeroize_failures != 0) {
        (void)fprintf(stderr, "FAIL: %d zeroize/hygiene check(s) failed\n", g_zeroize_failures);
        return 1;
    }

    printf("ALL AREION-PQ-C ZEROIZE TESTS PASSED.\n");
    return 0;
}
