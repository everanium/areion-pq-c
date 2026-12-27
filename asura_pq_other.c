/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 */

#include "areion_pq_internal.h"

#if defined(AREION_PQ_FORCE_PORTABLE) || defined(AREION_FORCE_PORTABLE) || \
    (!defined(__x86_64__) && !defined(_M_X64) && !defined(__aarch64__) && !defined(_M_ARM64))

void areion_pq_dispatch_extract_witness_asura256(
    uint8_t c[32], uint8_t w[352],
    const uint8_t m[32], const uint8_t key[32], const uint8_t tweak[16]) {
    areion_pq_extract_witness_asura256_purec(c, w, m, key, tweak);
}

#else
typedef int asura_pq_other_unused_t;
#endif
