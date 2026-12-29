/*
 * Copyright (c) 2026 Andrey Kuvshinov
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 * See LICENSE-APACHE and LICENSE-MIT for details.
 */

#ifndef PQCLEAN_FAESTASURA128F_CLEAN_API_H
#define PQCLEAN_FAESTASURA128F_CLEAN_API_H

#include <stddef.h>
#include <stdint.h>

#define PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_SECRETKEYBYTES 64
#define PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_PUBLICKEYBYTES 48
#define PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_BYTES          8480
#define PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_SEEDBYTES      32
#define PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_ALGNAME        "FAEST-ASURA-128f"
#define PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_VERSION        "0.4.1"

#define PQCLEAN_FAEST_ASURA_128F_CLEAN_CRYPTO_SECRETKEYBYTES PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_SECRETKEYBYTES
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_CRYPTO_PUBLICKEYBYTES PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_PUBLICKEYBYTES
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_CRYPTO_BYTES          PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_BYTES
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_CRYPTO_SEEDBYTES      PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_SEEDBYTES
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_CRYPTO_ALGNAME        PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_ALGNAME
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_CRYPTO_VERSION        PQCLEAN_FAESTASURA128F_CLEAN_CRYPTO_VERSION

int PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_seed_keypair(
    uint8_t *pk, uint8_t *sk, const uint8_t *seed);

int PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_keypair(
    uint8_t *pk, uint8_t *sk);

int PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_signature(
    uint8_t *sig, size_t *siglen,
    const uint8_t *m, size_t mlen, const uint8_t *sk);

int PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_verify(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen, const uint8_t *pk);

int PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign(
    uint8_t *sm, size_t *smlen,
    const uint8_t *m, size_t mlen, const uint8_t *sk);

int PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_open(
    uint8_t *m, size_t *mlen,
    const uint8_t *sm, size_t smlen, const uint8_t *pk);

#define PQCLEAN_FAEST_ASURA_128F_CLEAN_crypto_sign_seed_keypair PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_seed_keypair
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_crypto_sign_keypair      PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_keypair
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_crypto_sign_signature    PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_signature
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_crypto_sign_verify       PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_verify
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_crypto_sign              PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign
#define PQCLEAN_FAEST_ASURA_128F_CLEAN_crypto_sign_open         PQCLEAN_FAESTASURA128F_CLEAN_crypto_sign_open

#endif /* PQCLEAN_FAESTASURA128F_CLEAN_API_H */
