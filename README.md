## Areion-PQ & ASURA-PQ: Post-Quantum Signatures (FAEST, SLH-DSA) & Wide-Block Hybrid Encryption (HPKE, TEM2-SIV, ASURA-SIV) C + Assembly Reference Library

C99 + Assembly reference implementation of three post-quantum and wide-block cryptographic tracks built on the **Areion-256** and **Areion-512** permutations (TCHES 2023) and the **ASURA-256** tweakable block cipher (INDOCRYPT 2024):
1. **FAEST-Areion & FAEST-ASURA**: VOLE-in-the-Head (VOLEitH) and QuickSilver degree-2 polynomial zero-knowledge signatures with free final-round S-box witnesses — 288 witness bytes (32 free S-boxes in Round 9) for FAEST-Areion-128s/f and FAEST-Areion-256s/f, 576 witness bytes (64 free S-boxes) for FAEST-Areion-EM2-256s/f, and 352 witness bytes (32 free S-boxes in the 12th sub-round) for FAEST-ASURA-128s/f and FAEST-ASURA-256s/f.
2. **SLH-DSA-Areion & SLH-DSA-ASURA**: NIST FIPS 205 stateless hash-based signatures instantiated with clamped-capacity DM512, middle-tweak TEM, SoEM256 PRFs, and 4-way batched 12-subround ASURA-256 Matyas-Meyer-Oseas chain hashing (SLH-DSA-Areion-128f/s, SLH-DSA-Areion-256f/s, SLH-DSA-Areion-TEM-256f, SLH-DSA-ASURA-128f/s, SLH-DSA-ASURA-256f/s).
3. **Areion-HPKE / Areion-TEM2-SIV & HPKE-ASURA / ASURA-SIV**: Post-quantum Hybrid Public-Key Encryption DEM (`areion_pq_kdf_expand` + deterministic sequence-numbered HPKE sealing), 512-bit wide-block misuse-resistant authenticated encryption (Areion-TEM2-SIV) with 2^341.3 classical / 2^170.7 quantum Beyond-Birthday-Bound (BBB) security, and 256-bit wide-block misuse-resistant authenticated encryption (ASURA-SIV) with a 2-stage non-linear per-message KDF.

Built on **[`everanium/areion-c`](https://github.com/everanium/areion-c)**. Companion Go + Assembly reference library: **[`everanium/areion-pq`](https://github.com/everanium/areion-pq)**.

[![C Standard: C99 / C11](https://img.shields.io/badge/C-C99_%2F_C11-blue.svg)](areion_pq.h)
[![static-analysis: passing](https://img.shields.io/badge/static--analysis-passing-green)](Makefile)
[![Coverage](https://img.shields.io/badge/coverage-99%25-brightgreen)](https://github.com/everanium/areion-pq-c)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)

---

## Overview

`libareion_pq` constructs post-quantum signatures, key derivation, and wide-block authenticated encryption directly over hardware-accelerated Areion-256 (10-round) and Areion-512 (15-round) permutations ([Isobe et al., TCHES 2023](https://doi.org/10.46586/tches.v2023.i2.115-154); [ePrint 2023/794](https://eprint.iacr.org/2023/794)) and the 12-subround ASURA-256 tweakable block cipher ([Tanaka et al., INDOCRYPT 2024, LNCS vol. 15495](https://doi.org/10.1007/978-3-031-80308-6_7)):

- **Track 1 — FAEST-Areion & FAEST-ASURA (VOLE-in-the-Head Zero-Knowledge Signatures)**: Exploits the 2-branch Feistel structure of 10-round Areion-256 so that Round 9 requires **zero committed witness bytes** (32 free S-boxes out of 320 total S-boxes; 288 witness bytes = 2,304 bits for Areion-256, and 576 witness bytes = 4,608 bits for 20-round Areion-EM2-256), and similarly exploits the 12-subround ASURA-256 round structure so that sub-round 11 requires **zero committed witness bytes** (32 free S-boxes out of 384 total S-boxes; 352 witness bytes = 2,816 bits for FAEST-ASURA-128s/f with zero-gate `rot5` key wire routing, and for FAEST-ASURA-256s/f). Every S-box transition `(X, S)` is verified over GF(2^8) via the coupled degree-2 bilinear equations `Sq(X) * Y ⊕ X = 0` and `Sq(Y) * X ⊕ Y = 0` (`Y = AffineInv(S)`), which achieve 100% completeness (256 / 256 valid pairs, including `(0x00, 0x63)`) and 100% soundness (65,280 / 65,280 invalid pairs rejected) under QuickSilver polynomial authentication over GF(2^128) (Category 1 128s/f) and over the irreducible quadratic extension field GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127) (alpha = x^127, Tr(x^127) = 1; Category 5 256s/f and EM2-256s/f), with per-profile KDF domain separation (`"FAEST-AREION-<PROFILE>-ROOT"` / `"FAEST-ASURA-<PROFILE>-ROOT"`) for signature salt and GGM root-seed derivation.
- **Track 2 — SLH-DSA-Areion & SLH-DSA-ASURA (NIST FIPS 205 Stateless Hash-Based Signatures)**: Replaces sequential 64/80-round SHA-2 and SHAKE256 compression in NIST FIPS 205 with single-call `areion_dm512` (60 hardware AES instructions per 64-byte compression), 4-way batched `areion_soem256x4` address PRFs, middle-tweak `areion_tem_encrypt256`, and — in SLH-DSA-ASURA — pre-expanded 12-subround `areion_asura_encryptx4_rk` Matyas-Meyer-Oseas chain/FORS hashing (24 hardware AES instructions per 32-byte block across 4 parallel lanes).
- **Track 3 — Areion-HPKE / Areion-TEM2-SIV & HPKE-ASURA / ASURA-SIV Wide-Block AEAD**: Combines a domain-separated `areion_dm512` + `areion_soem512x4` sponge key derivation function (`areion_pq_kdf_expand`), deterministic HPKE key schedules and sequence-numbered sealing (`areion_pq_hpke_*` and `areion_pq_hpke_asura_*`), 512-bit wide-block Synthetic IV authenticated encryption (`areion_pq_tem2_siv_encrypt` / `areion_pq_tem2_siv_decrypt`, 2^341.3 classical / 2^170.7 quantum BBB security), and 256-bit wide-block Synthetic IV authenticated encryption (`areion_pq_asura_siv_encrypt` / `areion_pq_asura_siv_decrypt`) combining GF(2^256) PMAC+Horner authentication via `areion_asura_encryptx4_rk` with a 2-stage non-linear per-message KDF and 4-way XEX wide-block encryption (`areion_asura_encryptx4` / `areion_asura_decryptx4`).
- **Multi-Tier Hardware Dispatch & Portable Fallback**: Automatic runtime selection across `avx512`, `vaesavx2`, `vex`, `aesni`, `arm64`, and a constant-time 64-bit bitsliced software fallback (`purec`), verified at startup by a FIPS 140-3 Known-Answer Self-Test (`areion_pq_selftest`).
- **Constant-Time & Zeroization Hardening**: Zero external dependencies, strict ISO C99 / C11 / C++ (`extern "C"`), zero secret-dependent branches or table lookups, zero heap allocations (`malloc` and `free` never invoked), Intel CET `endbr64` + ARM64 `bti c` landing pads, automatic zeroization of unauthenticated TEM2-SIV, ASURA-SIV, and HPKE plaintext buffers, and epilogue scrubbing of temporary stack frames, SIMD vector registers, and scratch GPRs before every return.

---

## Public API (`areion_pq.h`)

**See [`API.md`](API.md) for the complete function-by-function specification, C prototypes, macro definitions, and SUPERCOP / PQClean wrapper interfaces.**

| Category | Exported Symbols (`areion_pq.h`) | Key / Seed | State / Witness / Sig | Summary |
| :--- | :--- | :---: | :---: | :--- |
| **[Constants & Sizes](API.md#1-types-and-constants)** | `AREION_PQ_VERSION*`, `AREION_PQ_API`, `AREION_PQ_BLOCK_SIZE`, `AREION_PQ_STATE{256,512}_SIZE`, `AREION_PQ_WITNESS{256,_EM2_256,_ASURA256}_SIZE`, `AREION_PQ_FAEST*`, `AREION_PQ_SLHDSA*`, `AREION_PQ_TEM2_SIV_*`, `AREION_PQ_ASURA_SIV_*`, `AREION_PQ_HPKE_*` | 32–128 B | 16–49,856 B | Semantic version macros, visibility macros, and byte-length constants across all three Areion and ASURA tracks |
| **[Tier Types & Dispatch](API.md#2-runtime-dispatch-self-test-and-memory-zeroization)** | `areion_pq_tier_t` (`AREION_PQ_TIER_AUTO`..`AREION_PQ_TIER_ARM64`), `areion_pq_tier{,_code,_supported}`, `areion_pq_available_tiers`, `areion_pq_set_tier{,_code}`, `areion_pq_use_hardware_acceleration`, `areion_pq_selftest`, `areion_pq_zeroize` | — | — | Runtime ISA tier introspection/override (synchronized with `areion-c`), FIPS 140-3 CAST `areion_pq_selftest`, and DSE-safe `areion_pq_zeroize` |
| **[Finite Fields & Orthomorphisms](API.md#31-gf28-gf2128-gf2256-and-key-orthomorphisms)** | `areion_pq_gf256_{mul,sq,inv,affine,affine_inv}`, `areion_pq_gf128_{mul,polymac}`, `areion_pq_gf256_field_mul`, `areion_pq_mul_ortho256`, `areion_pq_ortho_sigma256` | 1–32 B | 1–32 B | Constant-time GF(2^8), GF(2^128), and GF(2^256) arithmetic, Horner PolyMAC, and GF(2)-linear key orthomorphisms |
| **[Witness Primitives](API.md#32-288-s-box-and-576-s-box-witness-extraction-and-algebraic-verification)** | `areion_pq_extract_witness256{,_p2}`, `areion_pq_verify_witness256{,_p2}`, `areion_pq_extract_witness_em2_256`, `areion_pq_verify_witness_em2_256`, `areion_pq_extract_witness_asura256`, `areion_pq_verify_witness_asura256` | 32–64 B | 288 / 352 / 576 B | Hardware-accelerated 288-byte (P1, P2), 576-byte (2-EM), and 352-byte (ASURA-256) witness extraction and constant-time degree-2 GF(2^8) verification |
| **[Track 1: FAEST-Areion & FAEST-ASURA](API.md#4-track-1-faest-areion-and-faest-asura-vole-in-the-head-zero-knowledge-signatures)** | `areion_pq_faest_{keygen,sign,verify}{128s,128f,256s,256f}`, `areion_pq_faest_em2_{keygen,sign,verify}{256s,256f}`, `areion_pq_faest_asura_{keygen,sign,verify}{128s,128f,256s,256f}` | 32–96 B | 6,448–30,368 B | VOLE-in-the-Head + QuickSilver zero-knowledge signatures over Areion-256 (128s/f, 256s/f), 20-round Areion-EM2-256 (EM2-256s/f), and 12-subround ASURA-256 (ASURA-128s/f, ASURA-256s/f) |
| **[Track 2: SLH-DSA Tweakable Hashes](API.md#51-seed-expansion-address-compression-and-tweakable-hash-primitives)** | `areion_pq_slh_expand_seed{128,256}`, `areion_pq_slh_compact_adrs`, `areion_pq_slh_prf{128,256,256x4}`, `areion_pq_slh_f{128,256,_tem256}`, `areion_pq_slh_f_asura{128,128x4,256,256x4}`, `areion_pq_slh_h{128,256}`, `areion_pq_slh_tl{128,256}` | 16–64 B | 16–128 B | FIPS 205 seed expansion, 128-bit injective ADRS compression, SoEM256 PRFs, clamped-capacity DM512 / middle-tweak TEM hashes, and single/4-way ASURA-256 MMO chain hashes |
| **[Track 2: SLH-DSA Signatures](API.md#52-key-generation-signing-and-verification-entry-points)** | `areion_pq_slhdsa_{keygen,sign,verify}{128f,128s,256f,256s}`, `areion_pq_slhdsa_tem_{keygen,sign,verify}256f`, `areion_pq_slhdsa_asura_{keygen,sign,verify}{128f,128s,256f,256s}` | 32–128 B | 7,856–49,856 B | Stateless hash-based keygen, signing, and verification for SLH-DSA-Areion (128f/s, 256f/s, TEM-256f) and SLH-DSA-ASURA (128f/s, 256f/s) |
| **[Track 3: HPKE, TEM2-SIV & ASURA-SIV](API.md#6-track-3-hybrid-public-key-encryption-areion-hpke--hpke-asura-key-derivation-and-wide-block-aead-areion-tem2-siv--asura-siv)** | `areion_pq_kdf_expand`, `areion_pq_tem2_siv_{encrypt,decrypt}`, `areion_pq_hpke_derive_keys`, `areion_pq_hpke_{seal,open}_det`, `areion_pq_asura_siv_{encrypt,decrypt}`, `areion_pq_hpke_asura_derive_keys`, `areion_pq_hpke_asura_{seal,open}_det` | 32–128 B | 32 B tag | DM512 + SoEM512x4 KDF, 512-bit wide-block Areion-TEM2-SIV MRAE (2^341.3 BBB), 256-bit wide-block ASURA-SIV MRAE, and deterministic HPKE DEM sealing |
| **[SUPERCOP & PQClean Wrappers](API.md#8-supercop-ebacs-and-pqclean-c99-wrappers-supercop-pqclean)** | `supercop/crypto_sign/*` (18), `supercop/crypto_aead/{areion_tem2_siv512,asura_siv256}` (2), `pqclean/crypto_sign/*` (8) | 32–128 B | 32–49,856 B | 20 standard SUPERCOP (`eBACS`) `ref` directories and 8 standalone PQClean `clean` packages |

---

## Cryptographic Constructions & Security

### 1. Track 1: FAEST-Areion & FAEST-ASURA (VOLE-in-the-Head Zero-Knowledge Signatures)

FAEST-Areion and FAEST-ASURA adapt the FAEST ([Baum et al., CRYPTO 2023](https://eprint.iacr.org/2023/996)) VOLE-in-the-Head (VOLEitH) and QuickSilver ([Yang et al., CCS 2021](https://eprint.iacr.org/2021/076)) paradigm to the 10-round Areion-256 permutation and the 12-subround ASURA-256 tweakable block cipher.

#### Key Orthomorphisms (`areion_pq_mul_ortho256` and `areion_pq_ortho_sigma256`)
An unconstrained Even-Mansour relation `C = P1(M ⊕ K1) ⊕ K2` with independent `(K1, K2)` has 2^256 valid key pairs per `(M, C)` and admits a trivial 1-query forgery (`K2 = P1(M ⊕ K1) ⊕ C` for arbitrary `K1`). Setting `K2 = K1` eliminates extra key degrees of freedom in 1-round EM, but in 2-round EM2 (`C = P2(P1(M ⊕ K1) ⊕ K2) ⊕ K1 ⊕ K2`) causes the outer whitening mask `K1 ⊕ K2` to vanish. FAEST-Areion derives `K2 = L(K1)` via a GF(2)-linear orthomorphism `L` on GF(2)^256 (`rank(L) = 256 / 256` and `rank(I ⊕ L) = 256 / 256`):

- **Public-Tweak Orthomorphism (`areion_pq_mul_ortho256`, used in FAEST-Areion-128s/f and FAEST-Areion-256s/f)**:
  ```text
  K2 = (GF128Mul(T[0:16], K1[0:16]), GF128Mul(T[16:32], K1[16:32]))
  C  = P1_256(M ⊕ K1) ⊕ K2
  ```
  where `(T, M)` are expanded from `PK.seed` via `areion_soem512` and clamped so `T[0] |= 0x02`, `T[16] |= 0x02` (`T_0, T_1` not in `{0, 1}`), guaranteeing that both `K1 -> K2` and `K1 -> K1 ⊕ K2` are bijections over GF(2)^256 while remaining strictly linear in the secret witness wires `K1`.
- **Fixed-Key Feistel Orthomorphism (`areion_pq_ortho_sigma256`, used in FAEST-Areion-EM2-256s/f)**:
  ```text
  K2 = sigma(K1_L || K1_R) = K1_R || (K1_L ⊕ K1_R)
  C  = P2_256(P1_256(M ⊕ K1) ⊕ K2) ⊕ K1 ⊕ K2
  ```
  Since `sigma^2 ⊕ sigma ⊕ id = 0`, all three whitening masks `(K1, K2, K1 ⊕ K2)` have full GF(2) rank 256 / 256 with zero multiplication gates.

#### The 288-S-Box Round-9 Free-Witness Theorem
Each round `r` (0 <= `r` < 10) of Areion-256 updates the 16-byte active branch `A_r` and passive branch `B_r` via two 16-byte S-box layers (32 S-boxes/round, 320 S-boxes total):
```text
A_next_r = ShiftRows(SubBytes(A_r))
U_r      = MixColumns(A_next_r) ⊕ RC[r]
B_next_r = B_r ⊕ MixColumns(ShiftRows(SubBytes(U_r)))
```
Because `ShiftRows` and `MixColumns` are invertible GF(2)-linear maps, recording the 32-byte post-round state `(A_next_r, B_next_r)` for rounds `r = 0..8` (9 × 32 = 288 bytes = 2,304 bits) fixes both the input `(x0^(9), x1^(9)) = (A_next_8, B_next_8)` to Round 9 and, via the public boundary equation `(x0^(10), x1^(10)) = C ⊕ K2`, the output `(A_next_9, B_next_9)` of Round 9 with **zero committed witness bits in Round 9 (32 free S-boxes = 256 bits saved)**:
```text
S^(r,1) = InvShiftRows(A_next_r)
X^(r,2) = MixColumns(A_next_r) ⊕ RC[r]
S^(r,2) = InvShiftRows(InvMixColumns(B_r ⊕ B_next_r))
```
In 20-round FAEST-Areion-EM2-256, committing 576 witness bytes (288 B for P1 + 288 B for P2) similarly determines all 640 S-boxes (64 free S-boxes = 512 bits saved).

#### The 352-Byte FAEST-ASURA 12th-Subround Free-Witness Construction
In FAEST-ASURA, the one-way function evaluates the 12-subround ASURA-256 tweakable block cipher `C = ASURA(K32, tweak16, M_pub)`, where `(tweak16, M_pub)` are derived from `PK.seed` via domain-separated `areion_asura_encrypt_otf` (`"FAEST-ASURA-TWK0"` and `"FAEST-ASURA-MSG1"`):
- **Zero-Gate `rot5` Key Routing (128s, 128f)**: For 128-bit security (`k_bytes = 16`), the 16-byte secret key expands into 32 key wires via `K32[0..15] = K16[0..15]` and `K32[16 + j] = K16[(j + 5) & 15]`, requiring zero VOLE commitment overhead and zero XOR gates while preventing same-index half collisions across all 13 round tweakeys.
- **Public Tweakey Schedule + Linear `kappa` Key Wires**: The 13 public round-tweak masks `pubTK0[0..12]` and `pubTK1[0..12]` are expanded in the clear from `tweak16`, while the 32 secret key wires evolve across sub-rounds exclusively through the GF(2)-linear `kappa` permutation and byte-wise `xtime` doubling (GF(2^8) multiplication by `0x02`).
- **352-Byte Witness (32 Free S-Boxes in Sub-Round 11)**: Across 6 double-round steps (12 sub-rounds × 32 S-boxes = 384 S-boxes), committing the 32-byte intermediate states of sub-rounds 0..10 (11 × 32 = 352 bytes = 2,816 bits) fixes the input to sub-round 11 and, via the public ciphertext boundary `p = C ⊕ RTK12`, fixes the output of sub-round 11 with **zero committed witness bytes in the 12th sub-round (32 free S-boxes = 256 bits saved)**.

#### Coupled Degree-2 QuickSilver S-Box Equations over GF(2^8), GF(2^128), and GF(2^256)
For every S-box input byte `X` and output byte `S = Affine(X^254)`, let `Y = areion_pq_gf256_affine_inv(S) = X^254` in GF(2^8) = GF(2)[z] / (z^8 + z^4 + z^3 + z + 1) (`0x11B`). The naive relation `X * Y ⊕ 1 = 0` fails when `X = 0x00` (`S = 0x63`, `Y = 0x00`), whereas a single degree-2 relation `Sq(X) * Y ⊕ X = 0` admits 255 spurious solutions (`X = 0x00`, `S != 0x63`). `libareion_pq` enforces the coupled bilinear pair:
```text
C1(X, S) = GF256Mul(GF256Sq(X), Y) ⊕ X = 0
C2(X, S) = GF256Mul(GF256Sq(Y), X) ⊕ Y = 0
```
Since `GF256Sq` and `GF256AffineInv` are GF(2)-linear on bit wires, `C1` and `C2` are quadratic (degree 2) in the committed VOLE bit tags and achieve 100% completeness (256 / 256 valid pairs) and 100% soundness (0 / 65,280 invalid pairs accepted; see [`everanium/areion-pq/analysis/README.md` (Section B)](https://github.com/everanium/areion-pq/blob/main/analysis/README.md#b-quicksilver-gf28-degree-2-s-box-completeness-and-soundness)). All 5,120 bit-level quadratic constraints (320 S-boxes in Areion-256), 6,144 bit-level quadratic constraints (384 S-boxes in ASURA-256), or 10,240 bit-level quadratic constraints (640 S-boxes in Areion-EM2-256) are folded into a single QuickSilver linear combination using powers of a Fiat-Shamir challenge `chi` (`chi[0] |= 0x01`) over GF(2^128) for Category 1 (128s, 128f, 128-bit soundness) and over the irreducible quadratic extension field GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127) (alpha = x^127, Tr(x^127) = 1, evaluated via 3-multiply Karatsuba over `areion_pq_gf128_mul`) for Category 5 (256s, 256f, and EM2-256s/f, 256-bit soundness). During signing, each of the 10 FAEST parameter sets derives its 32-byte salt and GGM tree root seeds via `areion_pq_kdf_expand` under a distinct per-profile domain label (`"FAEST-AREION-{128S,128F,256S,256F,EM2-256S,EM2-256F}-ROOT"` and `"FAEST-ASURA-{128S,128F,256S,256F}-ROOT"`).

#### Parameter Sets & Comparison with FAEST-256 and FAEST-EM-256 (Rijndael-256)

| Scheme / Parameter Set | Underlying OWF | S-Boxes (Free) | Witness L (Bytes / Bits) | GGM Trees (tau) | PK (B) | SK (B) | Signature (B) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **FAEST-Areion-128s** | 10r Areion-256 (MulOrtho256) | 320 (32 free) | 304 B (2,432 b) | 13 | 48 | 64 | **6,448** |
| **FAEST-Areion-128f** | 10r Areion-256 (MulOrtho256) | 320 (32 free) | 304 B (2,432 b) | 16 | 48 | 64 | **7,456** |
| **FAEST-ASURA-128s** | 12-subround ASURA-256 (rot5 key) | 384 (32 free) | 368 B (2,944 b) | 13 | 48 | 64 | **7,280** |
| **FAEST-ASURA-128f** | 12-subround ASURA-256 (rot5 key) | 384 (32 free) | 368 B (2,944 b) | 16 | 48 | 64 | **8,480** |
| **FAEST-Areion-256s** | 10r Areion-256 (MulOrtho256) | 320 (32 free) | 320 B (2,560 b) | 26 | 64 | 96 | **18,208** |
| **FAEST-Areion-256f** | 10r Areion-256 (MulOrtho256) | 320 (32 free) | 320 B (2,560 b) | 32 | 64 | 96 | **20,512** |
| **FAEST-ASURA-256s** | 12-subround ASURA-256 | 384 (32 free) | 384 B (3,072 b) | 26 | 64 | 96 | **19,872** |
| **FAEST-ASURA-256f** | 12-subround ASURA-256 | 384 (32 free) | 384 B (3,072 b) | 32 | 64 | 96 | **22,560** |
| **FAEST-Areion-EM2-256s** | 20r Areion-EM2-256 (OrthoSigma256) | 640 (64 free) | 608 B (4,864 b) | 26 | 64 | 96 | **25,696** |
| **FAEST-Areion-EM2-256f** | 20r Areion-EM2-256 (OrthoSigma256) | 640 (64 free) | 608 B (4,864 b) | 32 | 64 | 96 | **30,368** |
| FAEST-EM-256 (degree-2) | 14r Rijndael-256 | 448 (32 / 0 free) | 448 / 480 B (3,584 / 3,840 b) | 32 | 64 | 96 | 23,796 / ~25,100 |
| FAEST-256 (degree-2) | 2 × 14r AES-256 + KeySched | 500 (0 free) | 512 B (4,096 b) | 32 | 64 | 96 | ~26,700 |
| FAEST-EM-256 / FAEST-256 (degree-3) | 14r Rijndael-256 / 2 × 14r AES-256 | 448 / 500 (2r compressed) | 224 / 276 B (1,792 / 2,208 b) | 32 | 64 | 96 | 18,084 / 20,856 |

Compared to 14-round Rijndael-256 (448 S-boxes; 448 B / 480 B degree-2 witness) and 2 × 14r AES-256 (500 S-boxes; 512 B degree-2 witness), FAEST-Areion-256s/f evaluates 320 S-boxes (32 free in Round 9; 320 B total witness) and FAEST-ASURA-256s/f evaluates 384 S-boxes (32 free in sub-round 11; 384 B total witness), reducing uncompressed degree-2 witness length without requiring degree-3 two-round witness compression.

---

### 2. Track 2: SLH-DSA-Areion & SLH-DSA-ASURA (NIST FIPS 205 Stateless Hash-Based Signatures)

SLH-DSA-Areion and SLH-DSA-ASURA instantiate the NIST FIPS 205 (SPHINCS+) framework with Areion-256, Areion-512, and ASURA-256 primitives:

1. **One-Time Seed Expansion (`areion_pq_slh_expand_seed128` / `areion_pq_slh_expand_seed256` and `areion_asura_expand_key`)**: Expands `PK.seed` into a 64-byte public key schedule `K_pub = K_pub1 || K_pub2` via `(areion_dm256(PK.seed), P2_256(PK.seed) ⊕ PK.seed)` and `SK.seed` into a 64-byte secret key schedule `K_sk` (or into `rk_pub[13][32]` via `areion_asura_expand_key` in SLH-DSA-ASURA).
2. **Clamped-Capacity DM512 Tweakable Hashes (Profile I — `areion_pq_slh_f128`, `areion_pq_slh_f256`, `areion_pq_slh_h128`, `areion_pq_slh_h256`, `areion_pq_slh_tl128`, `areion_pq_slh_tl256`)**:
   A naive feed-forward construction `F_naive(K_pub, ADRS, M1) = areion_tem_encrypt256(K_pub, ADRS, M1) ⊕ M1 = areion_dm256(M1 ⊕ W(ADRS))` suffers total tweak cancellation (quotient rank = 0 / 256), allowing a 1-query multi-target collision `M1' = M1 ⊕ W(ADRS) ⊕ W(ADRS')`. Instead:
   - **`areion_pq_slh_f256` (DM512-Clamped)** evaluates `areion_dm512((ADRS ⊕ K_pub1) || (M1 ⊕ K_pub2))`, clamping the 256-bit whitened address `ADRS ⊕ K_pub1` in the left 32-byte capacity half of `P1_512` (quotient rank = 256 / 256).
   - **`areion_pq_slh_f128` and `areion_pq_slh_h128`** pack `(PK.seed || ADRS || M1) ⊕ K_pub` and `(PK.seed || areion_pq_slh_compact_adrs(ADRS) || M1 || M2) ⊕ K_pub` into a single `areion_dm512` call, where `areion_pq_slh_compact_adrs` extracts all 16 active FIPS 205 address bytes (GF(2) rank 128 / 128).
3. **Middle-Tweak TEM Tweakable Hash (Profile II — `areion_pq_slh_f_tem256` for SLH-DSA-Areion-TEM-256f)**:
   ```text
   SLHFTEM256(K_pub, ADRS, M1) = areion_tem_encrypt256(K_pub, M1, ADRS) ⊕ M1
                               = P1_256(ADRS ⊕ W(M1)) ⊕ W(M1) ⊕ M1,   W(M1) = P2_256(M1 ⊕ K_pub2) ⊕ K_pub1
   ```
   Feeding `M1` through `P2_256` as the nonlinear tweak mask while encrypting `ADRS` inside `P1_256` decouples `ADRS` from the outer feed-forward `⊕ W(M1) ⊕ M1` (quotient rank = 256 / 256; see [`everanium/areion-pq/analysis/README.md` (Section D)](https://github.com/everanium/areion-pq/blob/main/analysis/README.md#d-slh-dsa-areion-tweak-cancellation-rank-audit-and-ipm-multi-target-bounds)).
4. **4-Way Batched WOTS+ Secret-Key PRFs (`areion_pq_slh_prf256x4`) and 4-Way WOTS+ Chain Evaluation**: Evaluates `areion_soem256x4` and `areion_permute512x4` across 4 WOTS+ chains in parallel.
5. **12-Subround ASURA-256 Matyas-Meyer-Oseas Tweakable Chain Hashing (SLH-DSA-ASURA — `areion_pq_slh_f_asura128{,x4}`, `areion_pq_slh_f_asura256{,x4}`)**: Pre-expands the public ASURA round-key schedule `rk_pub[13][32]` once per `keygen`, `sign`, or `verify` call (using `rot5`-expanded `PK.seed` for n = 16 and direct 32-byte `PK.seed` for n = 32), compresses each 32-byte FIPS 205 `ADRS` to its 16 active bytes via `areion_pq_slh_compact_adrs`, and evaluates WOTS+ chains and FORS leaves via 4-way batched `areion_asura_encryptx4_rk` with Matyas-Meyer-Oseas feed-forward (24 hardware AES instructions per 32-byte evaluation).

#### Parameter Sets & Comparison with NIST FIPS 205 (SLH-DSA-SHA2 / SLH-DSA-SHAKE)

| Parameter Set | Category | n (B) | (h, d, h', a, k, len) | PK (B) | SK (B) | Signature (B) | Tweakable Chain Hash F |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **SLH-DSA-ASURA-128f** | Cat 1 | 16 | (66, 22, 3, 6, 33, 35) | 32 | 64 | **17,088** | 1 × 12-subround ASURA-256 MMO (24 AES insts, 4× batched) |
| **SLH-DSA-ASURA-128s** | Cat 1 | 16 | (63, 7, 9, 12, 14, 35) | 32 | 64 | **7,856** | 1 × 12-subround ASURA-256 MMO (24 AES insts, 4× batched) |
| **SLH-DSA-Areion-128f** | Cat 1 | 16 | (66, 22, 3, 6, 33, 35) | 32 | 64 | **17,088** | 1 × 15r DM512 (60 AES insts) |
| **SLH-DSA-Areion-128s** | Cat 1 | 16 | (63, 7, 9, 12, 14, 35) | 32 | 64 | **7,856** | 1 × 15r DM512 (60 AES insts) |
| **SLH-DSA-ASURA-256f** | Cat 5 | 32 | (68, 17, 4, 9, 35, 67) | 64 | 128 | **49,856** | 1 × 12-subround ASURA-256 MMO (24 AES insts, 4× batched) |
| **SLH-DSA-ASURA-256s** | Cat 5 | 32 | (64, 8, 8, 14, 22, 67) | 64 | 128 | **29,792** | 1 × 12-subround ASURA-256 MMO (24 AES insts, 4× batched) |
| **SLH-DSA-Areion-256f** | Cat 5 | 32 | (68, 17, 4, 9, 35, 67) | 64 | 128 | **49,856** | 1 × 15r DM512-Clamped (60 AES insts) |
| **SLH-DSA-Areion-256s** | Cat 5 | 32 | (64, 8, 8, 14, 22, 67) | 64 | 128 | **29,792** | 1 × 15r DM512-Clamped (60 AES insts) |
| **SLH-DSA-Areion-TEM-256f** | Cat 5 | 32 | (68, 17, 4, 9, 35, 67) | 64 | 128 | **49,856** | 1 × TEM-MiddleTweak (40 AES insts) |
| SLH-DSA-SHA2-128f / 256f | Cat 1 / 5 | 16 / 32 | FIPS 205 standard | 32 / 64 | 64 / 128 | 17,088 / 49,856 | 64r SHA-256 / 80r SHA-512 |
| SLH-DSA-SHAKE-128f / 256f | Cat 1 / 5 | 16 / 32 | FIPS 205 standard | 32 / 64 | 64 / 128 | 17,088 / 49,856 | 24r Keccak-f[1600] (136 B rate) |

---

### 3. Track 3: Hybrid Encryption (Areion-HPKE & HPKE-ASURA) and Wide-Block AEAD (Areion-TEM2-SIV & ASURA-SIV)

1. **`areion_pq_kdf_expand`**: Absorbs variable-length `secret` and `context` blocks through a domain-separated `areion_dm512` sponge (32 B rate, 32 B capacity), derives a 128-byte `areion_soem512` key via `P1_256` and `P2_256`, and expands arbitrary-length key material at 256 bytes per iteration using 4-way `areion_soem512x4`.
2. **Areion-TEM2-SIV (`areion_pq_tem2_siv_encrypt` / `areion_pq_tem2_siv_decrypt`)**:
   - **SIV Authentication**: Derives a secret GF(2^512) PMAC mask alongside the header digest in a single 4-way `areion_soem512x4` call, absorbs `ad` and `plaintext` in 256-byte (4 × 64 B) chunks via 4-way `areion_soem512x4` with GF(2^512) block masking and non-commutative GF(2^512) accumulation, and finalizes via `areion_dm512` into a 32-byte (256-bit) synthetic IV `tag`.
   - **Wide-Block Encryption**: Encrypts full 64-byte (512-bit) blocks via 4-way `areion_tem2_encrypt512x4` / `areion_tem2_decrypt512x4` tweaked by `tag || nonce[0:16] || block_counter || domain` (and any partial tail under 64 B via `areion_soem512`). Because `areion_soem512` and `TEM2-512` operate on 512-bit states over independent `(P1_512, P2_512)`, Areion-TEM2-SIV achieves **Beyond-Birthday-Bound (BBB) security up to 2^341.3 classical queries (2^170.7 quantum queries)** and full 256-bit nonce-misuse resistance (MRAE).
3. **Deterministic HPKE Key Derivation & Sealing (`areion_pq_hpke_derive_keys`, `areion_pq_hpke_seal_det`, `areion_pq_hpke_open_det`)**: Derives a 128-byte DEM key and 32-byte base nonce from a 32-byte KEM shared secret (such as ML-KEM-768 from NIST FIPS 203) and context `info`, and seals/opens sequence-numbered payloads (`base_nonce ⊕ seq`) with Areion-TEM2-SIV.
4. **ASURA-SIV & Deterministic HPKE-ASURA (`areion_pq_asura_siv_encrypt`, `areion_pq_asura_siv_decrypt`, `areion_pq_hpke_asura_derive_keys`, `areion_pq_hpke_asura_seal_det`, `areion_pq_hpke_asura_open_det`)**:
   - **SIV Authentication**: Splits a 64-byte key into `K_mac(32) || K_enc(32)`, pre-expands `rk_mac` via `areion_asura_expand_key`, derives four 256-bit masks `(acc, delta_ad, delta_pt, fin_mask)` from `nonce` in a single 4-way `areion_asura_encryptx4_rk` call, absorbs `ad` and `plaintext` in 128-byte (4 × 32 B) chunks with GF(2^256) (`x^256 + x^10 + x^5 + x^2 + 1`, feedback `0x425`) block masking and Horner accumulation, and finalizes `(len(ad), len(plaintext))` into a 32-byte synthetic IV `tag`.
   - **2-Stage Non-Linear KDF & 256-Bit XEX Wide-Block Encryption**: Derives `m_seed = ASURA_OTF(K_enc, "ASURASIV-KDF-ST1", tag) ⊕ tag ⊕ nonce`, expands `(K_msg, msg_tweak, L, tail_keystream)` via 4-way `areion_asura_encryptx4_otf` (or a single-block OTF fast path when payload length is under 32 bytes), pre-expands `rtk_msg` via `areion_asura_expand_tweakey`, and encrypts 128-byte batches via 4-way `areion_asura_encryptx4` / `areion_asura_decryptx4` under GF(2^256) XEX masking. HPKE-ASURA derives a 64-byte ASURA-SIV DEM key and 32-byte base nonce via `areion_pq_kdf_expand` and seals sequence-numbered payloads (`base_nonce ⊕ LE64(seq)`).

| AEAD Construction | Block Size | Key Size | Nonce / Tag | Classical Bound | Quantum Bound | Nonce-Misuse Behavior |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| AES-256-GCM (SP 800-38D) | 128 b | 256 b | 96 b / 128 b | 2^64.0 | 2^32.0 | Catastrophic (GHASH key recovery + stream reuse) |
| AES-256-GCM-SIV (RFC 8452) | 128 b | 256 b | 96 b / 128 b | 2^64.0 | 2^32.0 | 128-bit MRAE (capped by 128-bit block birthday bound) |
| **ASURA-SIV** | **256 b** | **512 b** | **256 b / 256 b** | **2^128.0** | **2^64.0** | **Full 256-bit SIV + per-message rekeyed 256-bit XEX TBC MRAE** |
| **Areion-TEM2-SIV** | **512 b** | **1024 b** | **256 b / 256 b** | **2^341.3 (2n/3)** | **2^170.7** | **Full 256-bit SIV + 512-bit wide-block TPRP MRAE** |

---

## Hardware Acceleration & ABI Support

`libareion_pq` automatically detects host CPU features and OS SIMD context support (`CPUID` + `XGETBV` on x86-64, `getauxval(AT_HWCAP)` / `sysctlbyname` on ARM64) and synchronizes its active tier with the underlying `areion-c` permutation tier:

| Tier | Architectures | Instructions Used | Accelerated Primitives |
| :--- | :--- | :--- | :--- |
| **`avx512`** | Intel Ice Lake, Tiger Lake, Rocket Lake, Xeon Ice Lake-SP+; AMD Zen 4+ (AVX-512F/DQ/BW/VL + VAES + VPCLMULQDQ) | `VAESENC`, `VAESDEC`, `VAESENCLAST`, `VPCLMULQDQ`, `VPXORQ`, `VMOVDQU64` | 512-bit ZMM VOLE row XOR (`areion_pq_vole_xor_row_avx512`), 4-way ZMM `areion_soem{256,512}x4`, `areion_tem2_{encrypt,decrypt}512x4`, & `areion_asura_{encrypt,decrypt}x4{,_rk,_otf}`, VEX `areion_pq_extract_witness{256,_asura256}_vex` & `areion_pq_gf128_{mul,polymac}_vpclmul` |
| **`vaesavx2`** | Intel Alder Lake+; AMD Zen 3 (AVX2 + VAES + VPCLMULQDQ) | `VAESENC`, `VAESDEC`, `VAESENCLAST`, `VPCLMULQDQ`, `VPXOR`, `VMOVDQU` | 256-bit YMM VOLE row XOR (`areion_pq_vole_xor_row_avx2`), 4-way YMM `areion_soem{256,512}x4`, `areion_tem2_{encrypt,decrypt}512x4`, & `areion_asura_{encrypt,decrypt}x4{,_rk,_otf}`, VEX `areion_pq_extract_witness{256,_asura256}_vex` & `areion_pq_gf128_{mul,polymac}_vpclmul` |
| **`vex`** | Intel Sandy Bridge+, AMD Bulldozer+ (AVX + AES-NI + PCLMULQDQ) | 3-operand VEX `VAESENC`, `VAESDEC`, `VAESENCLAST`, `VPCLMULQDQ`, `VPXOR`, `VPSHUFB` | Zero-copy VEX `areion_pq_extract_witness256_vex`, `areion_pq_extract_witness_asura256_vex`, `areion_pq_gf128_mul_vpclmul`, `areion_pq_gf128_polymac_vpclmul`, SSE2 VOLE row XOR |
| **`aesni`** | Intel Westmere+ (AES-NI + PCLMULQDQ without AVX) | Legacy 2-operand `AESENC`, `AESDEC`, `AESENCLAST`, `PCLMULQDQ`, `PXOR`, `PSHUFB` | `areion_pq_extract_witness256_aesni`, `areion_pq_extract_witness_asura256_aesni`, `areion_pq_gf128_mul_pclmul`, `areion_pq_gf128_polymac_pclmul`, `areion_pq_vole_xor_row_sse2` |
| **`arm64`** | ARMv8 Cryptographic Extension, Apple Silicon, AWS Graviton (NEON + AES + PMULL) | `AESE`, `AESMC`, `AESD`, `AESIMC`, `PMULL`, `PMULL2`, `TBL`, `EOR` | `areion_pq_extract_witness256_arm64`, `areion_pq_extract_witness_asura256_arm64`, 4-way `areion_asura_{encrypt,decrypt}x4{,_rk,_otf}`, `areion_pq_gf128_{mul,polymac}_pmull`, `areion_pq_vole_xor_row_neon` |
| **`purec`** | All architectures — verified across 9 `qemu-*-static` targets (`aarch64`, `riscv64`, `s390x` 64-bit BE, `ppc64le`, `arm` 32-bit, `i386` 32-bit, `mips64` 64-bit BE, `mips` 32-bit BE, `loongarch64`) plus native x86-64 | Constant-time 64-bit bitsliced Boyar–Peralta forward/inverse S-boxes & maskless GF(2^128) arithmetic | Portable constant-time software implementations across all Areion and ASURA post-quantum primitives |

> **Cross-OS & Cross-Assembler Support:**
> - **GNU GAS / Clang Integrated Assembler (`areion_pq_{amd64,arm64}.S`, `asura_pq_{amd64,arm64}.S`)**: Supports Linux ELF (`x86_64`, `aarch64`), macOS Mach-O (`x86_64`, `arm64`), and Windows MinGW-w64 COFF (`x86_64`) via `asm_abi.h` (with stackless Windows x64 `XMM0..XMM5`-only kernels in `asura_pq_amd64.S` and parameter register remapping).
> - **Microsoft Visual Studio (`msvc/areion_pq_{amd64,arm64}.asm`, `msvc/asura_pq_{amd64,arm64}.asm`)**: Pre-generated MASM (`ml64.exe`) and ARMASM64 (`armasm64.exe`) sources selected automatically by `CMakeLists.txt` when building with MSVC.

> **Register and stack zeroization:** Every hardware assembly kernel in `areion_pq_amd64.S`, `areion_pq_arm64.S`, `asura_pq_amd64.S`, and `asura_pq_arm64.S` executes with a zero-byte stack frame (`areion_pq_extract_witness_asura256_{aesni,vex}` uses 11 volatile XMM registers `%xmm0..%xmm9, %xmm15` on SysV x86-64 and 6 volatile XMM registers `%xmm0..%xmm5` on Win64/MASM; `areion_pq_extract_witness_asura256_arm64` uses only volatile `v0..v7, v16..v20` within AAPCS64 volatile `v0..v7, v16..v31`) and clears all touched vector and scratch general-purpose registers before returning. Composite C routines (`areion_pq_purec.c`, `asura_pq_purec.c`) perform zero heap allocations, scrub local workspaces via DSE-resistant `areion_pq_secure_wipe`, wipe their software stack frame (`areion_pq_wipe_software_stack`), and clobber volatile scratch GPRs (`areion_pq_clobber_scratch_gprs`). 128-bit FAEST (FAEST-Areion-128s/f and FAEST-ASURA-128s/f), all SLH-DSA-Areion and SLH-DSA-ASURA variants, and all Areion-TEM2-SIV / ASURA-SIV / HPKE routines fit within default 128 KiB musl worker-thread stacks, while 256-bit FAEST (FAEST-Areion-256s/f, FAEST-Areion-EM2-256s/f, and FAEST-ASURA-256s/f) requires at least 256 KiB of thread stack (`pthread_attr_setstacksize`). Verified across all tiers by `areion_pq_zeroize_test.c` and `scripts/audit_asm_epilogues.py`.

---

## Benchmarks

### 1. Intel® Core™ i7-11700K @ 3.60GHz (Rocket Lake, x86-64)

3-run averaged throughput measured across all 5 execution tiers on the same physical CPU (`./areion_pq_test --bench --tier=<tier>`, 3.60 GHz):

#### Finite-Field, Witness Extraction, Tweakable Hash, KDF & Wide-Block AEAD Primitives (MB/s, ns/op)

| Operation | `purec` | `aesni` | `vex` | `vaesavx2` | `avx512` | c/B (best) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`areion_pq_gf128_mul` (16 B)** | 50.2 (319.09 ns) | 5,081.3 (3.15 ns) | 5,545.4 (2.88 ns) | 5,539.3 (2.89 ns) | 5,440.9 (2.94 ns) | 0.65 |
| **`areion_pq_gf128_polymac` (256 B)** | 36.5 (7,016.28 ns) | 2,449.8 (104.50 ns) | 2,485.9 (102.98 ns) | 2,478.2 (103.30 ns) | 2,473.0 (103.52 ns) | 1.45 |
| **`areion_pq_extract_witness256` (288 B)** | 252.3 (1,141.46 ns) | 47,131.6 (6.11 ns) | 49,167.5 (5.86 ns) | 48,964.9 (5.88 ns) | 46,586.2 (6.22 ns) | 0.07 |
| **`areion_pq_verify_witness256` (288 B)** | 32.6 (8,837.87 ns) | 15,232.7 (18.91 ns) | 15,213.6 (18.94 ns) | 15,601.6 (18.46 ns) | 15,523.0 (18.56 ns) | 0.23 |
| **`areion_pq_extract_witness_em2_256` (576 B)** | 263.9 (2,182.82 ns) | 27,403.2 (21.02 ns) | 29,059.2 (19.82 ns) | 28,625.2 (20.12 ns) | 28,842.6 (19.98 ns) | 0.12 |
| **`areion_pq_verify_witness_em2_256` (576 B)** | 32.7 (17,628.50 ns) | 13,339.4 (43.19 ns) | 13,099.2 (43.98 ns) | 13,652.4 (42.19 ns) | 13,541.4 (42.54 ns) | 0.26 |
| **`areion_pq_extract_witness_asura256` (352 B)** | 217.2 (1,620.48 ns) | 12,842.0 (27.41 ns) | 12,847.3 (27.40 ns) | 12,825.0 (27.45 ns) | 12,831.5 (27.43 ns) | 0.28 |
| **`areion_pq_verify_witness_asura256` (352 B)** | 32.9 (10,697.79 ns) | 8,492.8 (41.45 ns) | 8,804.0 (39.99 ns) | 8,861.3 (39.72 ns) | 8,654.0 (40.68 ns) | 0.41 |
| **`areion_pq_slh_f_asura128` (16 B)** | 7.0 (2,278.07 ns) | 102.8 (155.59 ns) | 101.4 (157.83 ns) | 100.9 (158.63 ns) | 101.0 (158.42 ns) | 35.01 |
| **`areion_pq_slh_f_asura128x4` (64 B)** | 19.6 (3,263.26 ns) | 369.0 (173.48 ns) | 368.7 (173.58 ns) | 387.4 (165.21 ns) | 371.0 (172.48 ns) | 9.29 |
| **`areion_pq_slh_f_asura256` (32 B)** | 14.0 (2,284.90 ns) | 211.2 (151.59 ns) | 211.5 (151.30 ns) | 212.0 (150.99 ns) | 211.0 (151.66 ns) | 16.99 |
| **`areion_pq_slh_f_asura256x4` (128 B)** | 39.9 (3,210.95 ns) | 735.4 (174.08 ns) | 720.2 (177.73 ns) | 789.2 (162.18 ns) | 770.9 (166.07 ns) | 4.56 |
| **`areion_pq_kdf_expand` (1,024 B)** | 51.4 (19,907.14 ns) | 1,476.3 (693.64 ns) | 1,740.7 (588.29 ns) | 2,165.7 (472.83 ns) | 2,184.0 (468.87 ns) | 1.65 |
| **`areion_pq_tem2_siv_encrypt` (4,096 B)** | 26.9 (152,328.45 ns) | 719.9 (5,691.16 ns) | 848.8 (4,825.30 ns) | 1,396.1 (2,933.97 ns) | 1,531.7 (2,674.14 ns) | 2.35 |
| **`areion_pq_tem2_siv_decrypt` (4,096 B)** | 24.9 (164,288.09 ns) | 528.8 (7,746.58 ns) | 571.3 (7,168.82 ns) | 962.0 (4,257.69 ns) | 1,243.0 (3,295.09 ns) | 2.90 |
| **`areion_pq_asura_siv_encrypt` (4,096 B)** | 24.7 (165,937.17 ns) | 1,367.3 (2,995.72 ns) | 1,389.3 (2,948.28 ns) | 1,543.2 (2,654.22 ns) | 1,413.3 (2,898.13 ns) | 2.33 |
| **`areion_pq_asura_siv_decrypt` (4,096 B)** | 25.1 (162,916.67 ns) | 1,199.7 (3,414.41 ns) | 1,244.6 (3,291.06 ns) | 1,358.0 (3,017.17 ns) | 1,234.6 (3,321.17 ns) | 2.65 |
| **`areion_pq_hpke_asura_seal_det` (4,096 B)** | 23.3 (176,000.98 ns) | 1,238.5 (3,307.35 ns) | 1,289.6 (3,176.17 ns) | 1,420.6 (2,883.48 ns) | 1,302.1 (3,146.30 ns) | 2.53 |
| **`areion_pq_hpke_asura_open_det` (4,096 B)** | 23.4 (175,210.61 ns) | 1,126.4 (3,636.33 ns) | 1,154.4 (3,549.01 ns) | 1,276.8 (3,208.05 ns) | 1,184.4 (3,458.41 ns) | 2.82 |

#### Post-Quantum Signatures: FAEST-Areion, FAEST-ASURA, SLH-DSA-Areion & SLH-DSA-ASURA (ops/s, ns/op)

| Operation | `purec` | `aesni` | `vex` | `vaesavx2` | `avx512` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`areion_pq_faest_sign128f`** | 28.3 (35,289,500 ns) | 562.6 (1,777,479 ns) | 548.7 (1,822,594 ns) | 688.5 (1,452,339 ns) | 723.4 (1,382,297 ns) |
| **`areion_pq_faest_verify128f`** | 28.8 (34,780,500 ns) | 627.6 (1,593,344 ns) | 609.4 (1,641,073 ns) | 763.5 (1,309,693 ns) | 788.8 (1,267,672 ns) |
| **`areion_pq_faest_sign256f`** | 10.5 (94,925,833 ns) | 236.0 (4,236,646 ns) | 233.8 (4,277,229 ns) | 285.2 (3,506,104 ns) | 287.0 (3,484,854 ns) |
| **`areion_pq_faest_verify256f`** | 10.7 (93,531,333 ns) | 261.8 (3,819,229 ns) | 258.8 (3,863,250 ns) | 315.1 (3,173,688 ns) | 318.4 (3,140,521 ns) |
| **`areion_pq_faest_em2_sign256f`** | 6.5 (154,476,000 ns) | 152.4 (6,563,542 ns) | 152.4 (6,561,500 ns) | 185.1 (5,401,854 ns) | 189.3 (5,282,542 ns) |
| **`areion_pq_faest_em2_verify256f`** | 6.6 (152,398,833 ns) | 172.8 (5,786,354 ns) | 170.7 (5,859,438 ns) | 209.0 (4,783,750 ns) | 218.1 (4,584,958 ns) |
| **`areion_pq_faest_asura_sign128s`** | 8.6 (116,481,667 ns) | 195.6 (5,113,583 ns) | 193.6 (5,166,438 ns) | 256.3 (3,902,188 ns) | 276.6 (3,614,812 ns) |
| **`areion_pq_faest_asura_verify128s`** | 8.6 (115,718,833 ns) | 211.2 (4,735,646 ns) | 207.0 (4,830,354 ns) | 279.7 (3,574,917 ns) | 294.4 (3,396,438 ns) |
| **`areion_pq_faest_asura_sign128f`** | 23.2 (43,132,250 ns) | 491.4 (2,034,896 ns) | 490.9 (2,036,917 ns) | 624.0 (1,602,625 ns) | 652.1 (1,533,505 ns) |
| **`areion_pq_faest_asura_verify128f`** | 23.6 (42,354,583 ns) | 562.0 (1,779,219 ns) | 538.9 (1,855,490 ns) | 693.1 (1,442,760 ns) | 728.0 (1,373,698 ns) |
| **`areion_pq_faest_asura_sign256s`** | 3.5 (288,572,333 ns) | 84.2 (11,876,292 ns) | 79.9 (12,516,167 ns) | 109.3 (9,145,042 ns) | 113.5 (8,810,542 ns) |
| **`areion_pq_faest_asura_verify256s`** | 3.5 (286,229,667 ns) | 89.0 (11,235,417 ns) | 89.5 (11,170,958 ns) | 114.6 (8,722,292 ns) | 119.6 (8,363,417 ns) |
| **`areion_pq_faest_asura_sign256f`** | 8.9 (112,884,167 ns) | 207.8 (4,811,375 ns) | 201.6 (4,960,979 ns) | 252.7 (3,957,708 ns) | 257.8 (3,879,688 ns) |
| **`areion_pq_faest_asura_verify256f`** | 9.0 (110,820,667 ns) | 232.0 (4,310,667 ns) | 231.8 (4,313,354 ns) | 279.3 (3,580,562 ns) | 290.7 (3,439,938 ns) |
| **`areion_pq_slhdsa_sign128f`** | 7.6 (132,021,500 ns) | 371.7 (2,690,104 ns) | 370.0 (2,702,375 ns) | 369.3 (2,708,062 ns) | 369.8 (2,704,323 ns) |
| **`areion_pq_slhdsa_verify128f`** | 123.8 (8,077,292 ns) | 6,056.9 (165,102 ns) | 5,971.1 (167,474 ns) | 6,025.0 (165,976 ns) | 6,024.3 (165,993 ns) |
| **`areion_pq_slhdsa_sign256f`** | 4.2 (235,775,500 ns) | 171.4 (5,833,042 ns) | 172.1 (5,810,229 ns) | 180.5 (5,539,604 ns) | 174.2 (5,741,188 ns) |
| **`areion_pq_slhdsa_verify256f`** | 86.1 (11,620,375 ns) | 4,461.9 (224,120 ns) | 4,426.1 (225,932 ns) | 4,343.3 (230,242 ns) | 4,434.7 (225,492 ns) |
| **`areion_pq_slhdsa_tem_sign256f`** | 1.7 (576,712,167 ns) | 86.3 (11,594,125 ns) | 86.3 (11,584,083 ns) | 86.4 (11,575,583 ns) | 86.1 (11,610,333 ns) |
| **`areion_pq_slhdsa_tem_verify256f`** | 59.9 (16,693,042 ns) | 3,053.1 (327,539 ns) | 3,060.7 (326,725 ns) | 3,064.7 (326,296 ns) | 3,064.4 (326,328 ns) |
| **`areion_pq_slhdsa_asura_sign128f`** | 10.8 (92,485,250 ns) | 636.9 (1,570,068 ns) | 656.0 (1,524,495 ns) | 754.7 (1,324,948 ns) | 709.3 (1,409,875 ns) |
| **`areion_pq_slhdsa_asura_verify128f`** | 121.6 (8,226,250 ns) | 7,195.0 (138,985 ns) | 7,133.3 (140,188 ns) | 8,217.6 (121,691 ns) | 7,734.7 (129,287 ns) |
| **`areion_pq_slhdsa_asura_sign128s`** | — | 33.6 (29,720,667 ns) | 34.0 (29,444,667 ns) | 38.8 (25,765,167 ns) | 36.5 (27,378,667 ns) |
| **`areion_pq_slhdsa_asura_verify128s`** | 359.9 (2,778,750 ns) | 20,689.7 (48,333 ns) | 20,676.0 (48,365 ns) | 23,397.0 (42,741 ns) | 22,231.8 (44,981 ns) |
| **`areion_pq_slhdsa_asura_sign256f`** | 3.3 (299,792,500 ns) | 191.0 (5,235,458 ns) | 191.8 (5,214,688 ns) | 224.1 (4,462,812 ns) | 211.5 (4,728,104 ns) |
| **`areion_pq_slhdsa_asura_verify256f`** | 84.8 (11,791,375 ns) | 4,876.7 (205,057 ns) | 4,868.3 (205,410 ns) | 5,615.4 (178,081 ns) | 5,310.1 (188,320 ns) |
| **`areion_pq_slhdsa_asura_sign256s`** | — | 18.7 (53,434,333 ns) | 19.3 (51,738,333 ns) | 21.2 (47,201,167 ns) | 20.0 (50,018,167 ns) |
| **`areion_pq_slhdsa_asura_verify256s`** | 164.3 (6,086,458 ns) | 9,367.9 (106,748 ns) | 9,343.5 (107,026 ns) | 10,657.7 (93,829 ns) | 10,042.8 (99,574 ns) |

On Intel Core i7-11700K, `areion_pq_slhdsa_asura_verify128f` completes in **121.7 us (8,218 ops/s)** on `vaesavx2` (129.3 us on `avx512`), `areion_pq_slhdsa_asura_verify128s` in **42.7 us (23,397 ops/s)**, and `areion_pq_slhdsa_asura_verify256f` in **178.1 us (5,615 ops/s)**, while `areion_pq_faest_sign128f` / `areion_pq_faest_verify128f` run in **1.38 ms / 1.27 ms**, `areion_pq_faest_asura_sign128f` / `areion_pq_faest_asura_verify128f` in **1.53 ms / 1.37 ms**, `areion_pq_faest_asura_sign256f` / `areion_pq_faest_asura_verify256f` in **3.88 ms / 3.44 ms**, `areion_pq_kdf_expand` reaches **2,184.0 MB/s** (1.65 c/B), `areion_pq_asura_siv_encrypt` reaches **1,543.2 MB/s** (2.33 c/B), and `areion_pq_tem2_siv_encrypt` reaches **1,531.7 MB/s** (2.35 c/B).

### 2. AWS Graviton 4 (`c8g.4xlarge`, Neoverse-V2, 16 vCPUs, ARM64)

3-run averaged throughput measured on AWS Graviton 4 (`./areion_pq_test --bench --tier=<tier>`, `purec` bitsliced fallback vs `arm64` ARMv8 Cryptographic Extension at 2.80 GHz):

#### Finite-Field, Witness Extraction, Tweakable Hash, KDF & Wide-Block AEAD Primitives (MB/s, ns/op)

| Operation | `purec` | `arm64` | c/B (`arm64`) |
| :--- | :---: | :---: | :---: |
| **`areion_pq_gf128_mul` (16 B)** | 34.9 (458.62 ns) | 3,872.9 (4.13 ns) | 0.72 |
| **`areion_pq_gf128_polymac` (256 B)** | 44.2 (5,795.68 ns) | 1,717.9 (149.02 ns) | 1.63 |
| **`areion_pq_extract_witness256` (288 B)** | 209.8 (1,373.81 ns) | 19,481.7 (14.79 ns) | 0.14 |
| **`areion_pq_verify_witness256` (288 B)** | 33.5 (8,590.01 ns) | 8,845.5 (32.56 ns) | 0.32 |
| **`areion_pq_extract_witness_em2_256` (576 B)** | 237.2 (2,428.08 ns) | 11,799.2 (48.82 ns) | 0.24 |
| **`areion_pq_verify_witness_em2_256` (576 B)** | 33.9 (16,983.85 ns) | 6,794.1 (84.78 ns) | 0.41 |
| **`areion_pq_extract_witness_asura256` (352 B)** | 192.0 (1,833.88 ns) | 8,356.8 (42.12 ns) | 0.34 |
| **`areion_pq_verify_witness_asura256` (352 B)** | 33.3 (10,572.69 ns) | 6,095.6 (57.75 ns) | 0.46 |
| **`areion_pq_slh_f_asura128` (16 B)** | 6.4 (2,505.86 ns) | 45.2 (354.08 ns) | 61.96 |
| **`areion_pq_slh_f_asura128x4` (64 B)** | 19.9 (3,218.91 ns) | 169.2 (378.19 ns) | 16.55 |
| **`areion_pq_slh_f_asura256` (32 B)** | 12.8 (2,504.22 ns) | 91.0 (351.69 ns) | 30.77 |
| **`areion_pq_slh_f_asura256x4` (128 B)** | 39.7 (3,222.41 ns) | 342.7 (373.54 ns) | 8.17 |
| **`areion_pq_kdf_expand` (1,024 B)** | 47.2 (21,743.08 ns) | 1,076.1 (951.57 ns) | 2.60 |
| **`areion_pq_tem2_siv_encrypt` (4,096 B)** | 26.3 (155,706.71 ns) | 579.1 (7,073.36 ns) | 4.84 |
| **`areion_pq_tem2_siv_decrypt` (4,096 B)** | 23.9 (171,435.87 ns) | 533.3 (7,680.58 ns) | 5.25 |
| **`areion_pq_asura_siv_encrypt` (4,096 B)** | 25.6 (160,128.58 ns) | 1,391.1 (2,944.48 ns) | 2.01 |
| **`areion_pq_asura_siv_decrypt` (4,096 B)** | 26.3 (155,845.38 ns) | 1,192.1 (3,435.81 ns) | 2.35 |
| **`areion_pq_hpke_asura_seal_det` (4,096 B)** | 23.9 (171,661.78 ns) | 1,243.7 (3,293.42 ns) | 2.25 |
| **`areion_pq_hpke_asura_open_det` (4,096 B)** | 24.5 (167,405.92 ns) | 1,076.9 (3,803.71 ns) | 2.60 |

#### Post-Quantum Signatures: FAEST-Areion, FAEST-ASURA, SLH-DSA-Areion & SLH-DSA-ASURA (ops/s, ns/op)

| Operation | `purec` | `arm64` |
| :--- | :---: | :---: |
| **`areion_pq_faest_sign128f`** | 26.8 (37,331,917 ns) | 444.0 (2,252,115 ns) |
| **`areion_pq_faest_verify128f`** | 27.4 (36,482,417 ns) | 491.0 (2,036,479 ns) |
| **`areion_pq_faest_sign256f`** | 10.0 (99,851,000 ns) | 178.4 (5,604,729 ns) |
| **`areion_pq_faest_verify256f`** | 10.3 (97,526,167 ns) | 193.4 (5,171,833 ns) |
| **`areion_pq_faest_em2_sign256f`** | 6.3 (159,221,500 ns) | 110.2 (9,071,125 ns) |
| **`areion_pq_faest_em2_verify256f`** | 6.4 (156,297,167 ns) | 121.0 (8,267,875 ns) |
| **`areion_pq_faest_asura_sign128s`** | 8.0 (124,547,333 ns) | 181.3 (5,515,521 ns) |
| **`areion_pq_faest_asura_verify128s`** | 8.1 (123,646,167 ns) | 191.8 (5,214,354 ns) |
| **`areion_pq_faest_asura_sign128f`** | 22.1 (45,161,333 ns) | 389.4 (2,567,896 ns) |
| **`areion_pq_faest_asura_verify128f`** | 22.6 (44,345,000 ns) | 430.5 (2,322,969 ns) |
| **`areion_pq_faest_asura_sign256s`** | 3.2 (312,231,000 ns) | 74.9 (13,359,500 ns) |
| **`areion_pq_faest_asura_verify256s`** | 3.2 (310,061,333 ns) | 78.1 (12,809,500 ns) |
| **`areion_pq_faest_asura_sign256f`** | 8.5 (118,209,000 ns) | 156.2 (6,403,667 ns) |
| **`areion_pq_faest_asura_verify256f`** | 8.6 (115,882,000 ns) | 167.2 (5,979,708 ns) |
| **`areion_pq_slhdsa_sign128f`** | 6.3 (159,564,833 ns) | 191.7 (5,216,271 ns) |
| **`areion_pq_slhdsa_verify128f`** | 98.6 (10,144,958 ns) | 3,162.0 (316,253 ns) |
| **`areion_pq_slhdsa_sign256f`** | 3.8 (266,325,000 ns) | 112.2 (8,909,833 ns) |
| **`areion_pq_slhdsa_verify256f`** | 71.1 (14,063,500 ns) | 2,310.0 (432,904 ns) |
| **`areion_pq_slhdsa_tem_sign256f`** | 1.6 (619,566,500 ns) | 42.5 (23,531,833 ns) |
| **`areion_pq_slhdsa_tem_verify256f`** | 55.7 (17,948,167 ns) | 1,503.1 (665,302 ns) |
| **`areion_pq_slhdsa_asura_sign128f`** | 10.9 (91,986,250 ns) | 509.8 (1,961,667 ns) |
| **`areion_pq_slhdsa_asura_verify128f`** | 121.3 (8,242,000 ns) | 5,555.5 (180,003 ns) |
| **`areion_pq_slhdsa_asura_sign128s`** | — | 26.0 (38,420,000 ns) |
| **`areion_pq_slhdsa_asura_verify128s`** | 353.9 (2,825,635 ns) | 15,395.6 (64,953 ns) |
| **`areion_pq_slhdsa_asura_sign256f`** | 3.3 (304,399,000 ns) | 151.2 (6,612,333 ns) |
| **`areion_pq_slhdsa_asura_verify256f`** | 84.6 (11,815,625 ns) | 3,985.4 (250,915 ns) |
| **`areion_pq_slhdsa_asura_sign256s`** | — | 13.4 (74,543,333 ns) |
| **`areion_pq_slhdsa_asura_verify256s`** | 161.2 (6,205,229 ns) | 7,335.8 (136,318 ns) |

On AWS Graviton 4 (`arm64`), `areion_pq_slhdsa_asura_sign128f` / `areion_pq_slhdsa_asura_verify128f` complete in **1.96 ms / 180.0 us (5,556 ops/s)**, `areion_pq_slhdsa_asura_verify128s` in **65.0 us (15,396 ops/s)**, and `areion_pq_slhdsa_asura_sign256f` / `areion_pq_slhdsa_asura_verify256f` in **6.61 ms / 250.9 us (3,985 ops/s)**, while `areion_pq_faest_asura_sign128f` / `areion_pq_faest_asura_verify128f` run in **2.57 ms / 2.32 ms**, `areion_pq_faest_asura_sign256f` / `areion_pq_faest_asura_verify256f` in **6.40 ms / 5.98 ms**, and 256-bit pre-expanded `areion_pq_asura_siv_encrypt` reaches **1,391.1 MB/s (2.01 c/B)** — 2.40× faster than 512-bit 2-round `areion_pq_tem2_siv_encrypt` (579.1 MB/s, 4.84 c/B).

### 3. Comparison with Official NIST FIPS 205 (SLH-DSA-SHA2 / SHAKE), Official FAEST, & Wide-Block AEAD (ms/op)

3-run averaged Sign / Verify latencies (ms/op, >= 500 ms per benchmark pass) measured under identical conditions on the same **Intel Core i7-11700K (3.60 GHz, x86-64)** and **AWS Graviton 4 (`c8g.4xlarge`, Neoverse-V2, 2.80 GHz, ARM64)** hosts against [`open-quantum-safe/liboqs`](https://github.com/open-quantum-safe/liboqs) (`-O3 -march=native` / `-mcpu=neoverse-v2` + OpenSSL hardware SHA-NI / ARMv8 Crypto + AVX-512 / NEON Keccak), [`cloudflare/circl/sign/slhdsa`](https://github.com/cloudflare/circl), and [`faest-sign/faest-ref`](https://github.com/faest-sign/faest-ref) (`-O3` + AES-NI / ARMv8 AES + PCLMULQDQ / PMULL + AVX2 / NEON SHA3):

#### A. Stateless Hash-Based Signatures: SLH-DSA-ASURA & SLH-DSA-Areion vs. SLH-DSA-SHA2 & SLH-DSA-SHAKE (NIST FIPS 205)

| Scheme / Implementation | Sig (B) | i7-11700K (`avx512`) Sign / Verify (ms) | Graviton 4 (`arm64`) Sign / Verify (ms) | Construction / Baseline Speedup |
| :--- | :---: | :---: | :---: | :--- |
| **`areion_pq_slhdsa_asura_{sign,verify}128f` (`areion-pq-c`)** | **17,088** | **1.41 / 0.13** (129.3 us) | **1.96 / 0.18** (180.0 us) | **13.4× / 8.9× (x86), 11.1× / 7.5× (ARM64) vs `liboqs` SHA2** |
| **`areion_pq_slhdsa_{sign,verify}128f` (`areion-pq-c`)** | **17,088** | **2.70 / 0.17** (166.0 us) | **5.22 / 0.32** (316.3 us) | **15r `areion_dm512` + `areion_soem256x4`** |
| SLH-DSA-SHA2-128f (`cloudflare/circl` Go) | 17,088 | 12.21 / 0.74 | 12.88 / 0.79 | Official FIPS 205 Go SHA-256 baseline |
| SLH-DSA-SHA2-128f (`liboqs` C + OpenSSL) | 17,088 | 18.85 / 1.15 | 21.85 / 1.35 | Official FIPS 205 C SHA-NI / ARMv8 SHA2 |
| SLH-DSA-SHAKE-128f (`cloudflare/circl` Go) | 17,088 | 43.50 / 2.64 | 41.71 / 2.50 | Official FIPS 205 Go SHAKE256 baseline |
| SLH-DSA-SHAKE-128f (`liboqs` C + SIMD SHA3) | 17,088 | 29.52 / 1.73 | 31.86 / 1.89 | **20.9× (x86), 16.2× (ARM64) slower than SLH-DSA-ASURA-128f** |
| **`areion_pq_slhdsa_asura_{sign,verify}256f` (`areion-pq-c`)** | **49,856** | **4.73 / 0.19** (188.3 us) | **6.61 / 0.25** (250.9 us) | **13.4× / 9.1× (x86), 11.1× / 7.9× (ARM64) vs `liboqs` SHA2** |
| **`areion_pq_slhdsa_{sign,verify}256f` (`areion-pq-c`)** | **49,856** | **5.74 / 0.23** (225.5 us) | **8.91 / 0.43** (432.9 us) | **15r DM512-Clamped + `areion_soem256x4`** |
| **`areion_pq_slhdsa_tem_{sign,verify}256f` (`areion-pq-c`)** | **49,856** | **11.61 / 0.33** (326.3 us) | **23.53 / 0.67** (665.3 us) | **20r `areion_tem_encrypt256` (P2 + P1)** |
| SLH-DSA-SHA2-256f (`cloudflare/circl` Go) | 49,856 | 46.08 / 1.26 | 46.08 / 1.25 | Official FIPS 205 Go SHA-512 baseline |
| SLH-DSA-SHA2-256f (`liboqs` C + OpenSSL) | 49,856 | 63.50 / 1.72 | 73.63 / 1.97 | Official FIPS 205 C SHA-512 baseline |
| SLH-DSA-SHAKE-256f (`cloudflare/circl` Go) | 49,856 | 135.66 / 3.68 | 134.10 / 3.59 | Official FIPS 205 Go SHAKE256 baseline |
| SLH-DSA-SHAKE-256f (`liboqs` C + SIMD SHA3) | 49,856 | 100.45 / 2.76 | 109.39 / 2.83 | **21.2× (x86), 16.5× (ARM64) slower than SLH-DSA-ASURA-256f** |
| **`areion_pq_slhdsa_asura_{sign,verify}128s` (`areion-pq-c`)** | **7,856** | **27.38 / 0.04** (45.0 us) | **38.42 / 0.06** (65.0 us) | **14.4× / 8.9× (x86), 11.8× / 7.2× (ARM64) vs `liboqs` SHA2** |
| **`areion_pq_slhdsa_asura_{sign,verify}256s` (`areion-pq-c`)** | **29,792** | **50.02 / 0.10** (99.6 us) | **74.54 / 0.14** (136.3 us) | **12.9× / 8.4× (x86), 9.6× / 7.0× (ARM64) vs `liboqs` SHA2** |
| SLH-DSA-SHA2-128s / 256s (`liboqs` C + OpenSSL) | 7,856 / 29,792 | 392.94 / 0.40 · 645.67 / 0.84 | 455.07 / 0.47 · 714.47 / 0.96 | Small-sig (s) C SHA-2 baseline |
| SLH-DSA-SHAKE-128s / 256s (`liboqs` C + SIMD SHA3) | 7,856 / 29,792 | 616.74 / 0.65 · 1,016.06 / 1.27 | 664.96 / 0.66 · 1,076.17 / 1.40 | Small-sig (s) C SHAKE baseline |

#### B. VOLE-in-the-Head Signatures: FAEST-ASURA & FAEST-Areion vs. Official FAEST (`faest-ref`)

| Scheme / Implementation | Witness / Sig (B) | i7-11700K (`avx512`) Sign / Verify (ms) | Graviton 4 (`arm64`) Sign / Verify (ms) | OWF & GGM Tree PRG |
| :--- | :---: | :---: | :---: | :--- |
| **`areion_pq_faest_{sign,verify}128f` (`areion-pq-c`)** | **304 / 7,456** | **1.38 / 1.27** | **2.25 / 2.04** | **10r Areion-256 OWF + Areion PRG** |
| **`areion_pq_faest_asura_{sign,verify}128f` (`areion-pq-c`)** | **368 / 8,480** | **1.53 / 1.37** | **2.57 / 2.32** | **12-subround ASURA-256 TBC (32 free S-boxes) + Areion PRG** |
| `faest_128f` (`faest-ref` C) | 120 / 5,170 | 1.16 / 0.83 | 11.88 / 6.49 | 10r AES-128 OWF + SHAKE tree PRG |
| `faest_em_128f` (`faest-ref` C) | 80 / 4,170 | 1.13 / 0.72 | 9.17 / 4.46 | 10r AES-128-EM OWF + SHAKE tree PRG |
| **`areion_pq_faest_{sign,verify}256f` (`areion-pq-c`)** | **320 / 20,512** | **3.48 / 3.14** | **5.60 / 5.17** | **10r Areion-256 OWF + Areion PRG** |
| **`areion_pq_faest_asura_{sign,verify}256f` (`areion-pq-c`)** | **384 / 22,560** | **3.88 / 3.44** | **6.40 / 5.98** | **12-subround ASURA-256 TBC (32 free S-boxes) + Areion PRG** |
| **`areion_pq_faest_em2_{sign,verify}256f` (`areion-pq-c`)** | **608 / 30,368** | **5.28 / 4.58** | **9.07 / 8.27** | **20r Areion-EM2-256 (2^170.7 BBB)** |
| `faest_256f` (`faest-ref` C) | 276 / 20,856 | 4.91 / 3.88 | 53.01 / 31.82 | 2×14r AES-256 OWF + SHAKE tree PRG |
| `faest_em_256f` (`faest-ref` C) | 224 / 18,084 | 3.90 / 3.14 | 40.52 / 21.16 | 14r Rijndael-256-EM + SHAKE tree PRG |
| **`areion_pq_faest_asura_{sign,verify}128s` (`areion-pq-c`)** | **368 / 7,280** | **3.61 / 3.40** | **5.52 / 5.21** | **Small-sig (128s) ASURA-256 TBC + Areion PRG** |
| **`areion_pq_faest_asura_{sign,verify}256s` (`areion-pq-c`)** | **384 / 19,872** | **8.81 / 8.36** | **13.36 / 12.81** | **Small-sig (256s) ASURA-256 TBC + Areion PRG** |
| `faest_128s` / `faest_em_128s` (`faest-ref` C) | 120 / 4,066 · 80 / 3,466 | 8.40 / 5.61 · 5.89 / 4.78 | 32.57 / 22.04 · 16.44 / 9.61 | Small-sig (128s) FAEST baseline |
| `faest_256s` / `faest_em_256s` (`faest-ref` C) | 276 / 16,626 · 224 / 14,554 | 33.18 / 27.91 · 23.53 / 21.96 | 160.16 / 135.65 · 70.29 / 49.32 | Small-sig (256s) FAEST baseline |

#### C. Wide-Block Misuse-Resistant AEAD & Deterministic HPKE: ASURA-SIV vs. Areion-TEM2-SIV (4,096 B)

| Construction | Key / Nonce / Tag (B) | i7-11700K Best (MB/s, c/B) | i7-11700K `avx512` (MB/s) | Graviton 4 `arm64` (MB/s, c/B) |
| :--- | :---: | :---: | :---: | :---: |
| **`areion_pq_asura_siv_encrypt` (4 KB)** | 64 / 32 / 32 | **1,543.2 MB/s** (2.33 c/B) | 1,413.3 MB/s | **1,391.1 MB/s** (2.01 c/B) |
| **`areion_pq_asura_siv_decrypt` (4 KB)** | 64 / 32 / 32 | **1,358.0 MB/s** (2.65 c/B) | 1,234.6 MB/s | **1,192.1 MB/s** (2.35 c/B) |
| **`areion_pq_hpke_asura_seal_det` (4 KB)** | 32 / seq / 32 | **1,420.6 MB/s** (2.53 c/B) | 1,302.1 MB/s | **1,243.7 MB/s** (2.25 c/B) |
| **`areion_pq_tem2_siv_encrypt` (4 KB)** | 128 / 32 / 32 | **1,531.7 MB/s** (2.35 c/B) | 1,531.7 MB/s | **579.1 MB/s** (4.84 c/B) |
| **`areion_pq_tem2_siv_decrypt` (4 KB)** | 128 / 32 / 32 | **1,243.0 MB/s** (2.90 c/B) | 1,243.0 MB/s | **533.3 MB/s** (5.25 c/B) |

Because FAEST-Areion and FAEST-ASURA accelerate both the 256-bit OWF and the GGM tree / VOLE expansion (`areion_soem512x4`) on hardware AES pipelines rather than SHAKE256, `areion_pq_faest_asura_sign256f` (3.88 ms Sign / 3.44 ms Verify on Intel; 6.40 ms / 5.98 ms on Graviton 4) is **6.3×–8.3× faster at signing and 3.5×–5.3× faster at verification** on AWS Graviton 4 (`arm64`) than official `faest_em_256f` and `faest_256f`, while `areion_pq_faest_asura_sign256s` (13.36 ms / 12.81 ms on Graviton 4; 8.81 ms / 8.36 ms on Intel) is **5.3×–12.0× faster at signing and 3.9×–10.6× faster at verification** on AWS Graviton 4, and `areion_pq_faest_asura_sign128f` (2.57 ms / 2.32 ms) is **3.6×–4.6× faster at signing and 1.9×–2.8× faster at verification** on AWS Graviton 4. In stateless hash-based signatures, `areion_pq_slhdsa_asura_sign128f` (1.41 ms on Intel, 1.96 ms on Graviton 4) and `areion_pq_slhdsa_asura_sign256f` (4.73 ms on Intel, 6.61 ms on Graviton 4) achieve **11.1×–14.4× faster signing than `liboqs` SLH-DSA-SHA2** and **16.2×–22.5× faster signing than `liboqs` SLH-DSA-SHAKE**.

---

## Repository Layout, SUPERCOP (`eBACS`) & PQClean C99 Wrappers (`supercop/`, `pqclean/`)

- **Core Headers & Sources**: `areion_pq.h`, `areion_pq_internal.h`, `asm_abi.h`, `constants.c`, `cpu.c`, `cpu_{amd64,arm64,other}.c`, `areion_pq_{purec,amd64,arm64,other}.c`, and `asura_pq_{purec,amd64,arm64,other}.c`.
- **Hardware Assembly Kernels**: `areion_pq_{amd64,arm64}.S` and `asura_pq_{amd64,arm64}.S` (GNU GAS / Clang), plus `msvc/areion_pq_{amd64,arm64}.asm` and `msvc/asura_pq_{amd64,arm64}.asm` (MSVC MASM `ml64.exe` and ARMASM64 `armasm64.exe`, generated by `scripts/gen_msvc_asm.py` and audited by `scripts/audit_asm_epilogues.py`).
- **Build Systems & Verification Suites**: `Makefile`, `CMakeLists.txt` (configurable via `-DAREION_C_DIR=../areion-c`), `areion_pq_test.c`, `areion_pq_zeroize_test.c`, and `scripts/verify_cross_kat.py`.

Standard SUPERCOP (`eBACS`) C99 `ref` wrappers (`api.h` + `sign.c` / `encrypt.c`) and standalone PQClean `clean` packages (`api.h`, `sign.c`, `Makefile`) are provided in [`supercop/`](supercop/) and [`pqclean/`](pqclean/) and tested automatically during `make test` (`make test-supercop`, `make test-pqclean`, and `test_signatures_and_wrappers()` in `areion_pq_test.c`):

- **SUPERCOP (`supercop/`, 20 schemes — 18 `crypto_sign` + 2 `crypto_aead`)**:
  - `supercop/crypto_sign/faest_areion128s/ref/` (`crypto_sign` → `areion_pq_faest_{keygen,sign,verify}128s`)
  - `supercop/crypto_sign/faest_areion128f/ref/` (`crypto_sign` → `areion_pq_faest_{keygen,sign,verify}128f`)
  - `supercop/crypto_sign/faest_areion256s/ref/` (`crypto_sign` → `areion_pq_faest_{keygen,sign,verify}256s`)
  - `supercop/crypto_sign/faest_areion256f/ref/` (`crypto_sign` → `areion_pq_faest_{keygen,sign,verify}256f`)
  - `supercop/crypto_sign/faest_areion_em2_256s/ref/` (`crypto_sign` → `areion_pq_faest_em2_{keygen,sign,verify}256s`)
  - `supercop/crypto_sign/faest_areion_em2_256f/ref/` (`crypto_sign` → `areion_pq_faest_em2_{keygen,sign,verify}256f`)
  - `supercop/crypto_sign/faest_asura128s/ref/` (`crypto_sign` → `areion_pq_faest_asura_{keygen,sign,verify}128s`)
  - `supercop/crypto_sign/faest_asura128f/ref/` (`crypto_sign` → `areion_pq_faest_asura_{keygen,sign,verify}128f`)
  - `supercop/crypto_sign/faest_asura256s/ref/` (`crypto_sign` → `areion_pq_faest_asura_{keygen,sign,verify}256s`)
  - `supercop/crypto_sign/faest_asura256f/ref/` (`crypto_sign` → `areion_pq_faest_asura_{keygen,sign,verify}256f`)
  - `supercop/crypto_sign/slh_dsa_areion128f/ref/` (`crypto_sign` → `areion_pq_slhdsa_{keygen,sign,verify}128f`)
  - `supercop/crypto_sign/slh_dsa_areion128s/ref/` (`crypto_sign` → `areion_pq_slhdsa_{keygen,sign,verify}128s`)
  - `supercop/crypto_sign/slh_dsa_areion256f/ref/` (`crypto_sign` → `areion_pq_slhdsa_{keygen,sign,verify}256f`)
  - `supercop/crypto_sign/slh_dsa_areion256s/ref/` (`crypto_sign` → `areion_pq_slhdsa_{keygen,sign,verify}256s`)
  - `supercop/crypto_sign/slh_dsa_asura128f/ref/` (`crypto_sign` → `areion_pq_slhdsa_asura_{keygen,sign,verify}128f`)
  - `supercop/crypto_sign/slh_dsa_asura128s/ref/` (`crypto_sign` → `areion_pq_slhdsa_asura_{keygen,sign,verify}128s`)
  - `supercop/crypto_sign/slh_dsa_asura256f/ref/` (`crypto_sign` → `areion_pq_slhdsa_asura_{keygen,sign,verify}256f`)
  - `supercop/crypto_sign/slh_dsa_asura256s/ref/` (`crypto_sign` → `areion_pq_slhdsa_asura_{keygen,sign,verify}256s`)
  - `supercop/crypto_aead/areion_tem2_siv512/ref/` (`crypto_aead` → `areion_pq_tem2_siv_{encrypt,decrypt}`)
  - `supercop/crypto_aead/asura_siv256/ref/` (`crypto_aead` → `areion_pq_asura_siv_{encrypt,decrypt}`)
- **PQClean (`pqclean/`, 8 schemes)**:
  - `pqclean/crypto_sign/faest-areion-128f/clean/` (`PQCLEAN_FAESTAREION128F_CLEAN_*`)
  - `pqclean/crypto_sign/faest-areion-256f/clean/` (`PQCLEAN_FAESTAREION256F_CLEAN_*`)
  - `pqclean/crypto_sign/faest-asura-128f/clean/` (`PQCLEAN_FAESTASURA128F_CLEAN_*`)
  - `pqclean/crypto_sign/faest-asura-256f/clean/` (`PQCLEAN_FAESTASURA256F_CLEAN_*`)
  - `pqclean/crypto_sign/slh-dsa-areion-128f/clean/` (`PQCLEAN_SLHDSAAREION128F_CLEAN_*`)
  - `pqclean/crypto_sign/slh-dsa-areion-256f/clean/` (`PQCLEAN_SLHDSAAREION256F_CLEAN_*`)
  - `pqclean/crypto_sign/slh-dsa-asura-128f/clean/` (`PQCLEAN_SLHDSAASURA128F_CLEAN_*`)
  - `pqclean/crypto_sign/slh-dsa-asura-256f/clean/` (`PQCLEAN_SLHDSAASURA256F_CLEAN_*`)

---

## Reproduce

### 1. Build & Run Complete Test Suite (`make`)
```bash
# Build static/shared libraries and run unit + SUPERCOP + PQClean + pairwise tier matrix + zeroization + epilogue audit + ELF security (GNU_STACK, CET/BTI, nm -D) tests:
make test

# Run full signature test matrix (including all slow S-profile and EM2 variants):
./areion_pq_test --full

# Run extended dudect Welch's t-test constant-time timing verification:
./areion_pq_test --dudect

# Run active tier benchmark:
make bench

# Run live Go <-> C tier-by-tier and full Cartesian product (8 Go tiers x 8 C tiers = 64 pairs; 135 KAT vectors with --full):
make cross-kat
python3 scripts/verify_cross_kat.py --full

# Run static analysis suite (gcc -fanalyzer, clang-tidy, cppcheck):
make lint

# Run dynamic sanitizers (GCC/Clang ASan+UBSan with -fno-sanitize-recover=all, Clang MSan, Clang TSan):
make test-sanitizers

# Run Valgrind Memcheck / TIMECOP constant-time taint verification:
valgrind --error-exitcode=1 --track-origins=yes ./areion_pq_test
valgrind --error-exitcode=1 --track-origins=yes ./areion_pq_zeroize_test

# Run cross-architecture verification across qemu-*-static targets (aarch64+crypto, riscv64, s390x BE, ppc64le, arm, i386, mips64 BE, mips BE, loongarch64):
make test-qemu
```

### 2. Test & Benchmark Specific Execution Tiers
The environment variable `AREION_PQ_FORCE_TIER` (or `areion_pq_set_tier()`) forces the execution tier:
```bash
# Test individual tiers:
AREION_PQ_FORCE_TIER=purec    ./areion_pq_test && AREION_PQ_FORCE_TIER=purec    ./areion_pq_zeroize_test
AREION_PQ_FORCE_TIER=aesni    ./areion_pq_test && AREION_PQ_FORCE_TIER=aesni    ./areion_pq_zeroize_test
AREION_PQ_FORCE_TIER=vex      ./areion_pq_test && AREION_PQ_FORCE_TIER=vex      ./areion_pq_zeroize_test
AREION_PQ_FORCE_TIER=vaesavx2 ./areion_pq_test && AREION_PQ_FORCE_TIER=vaesavx2 ./areion_pq_zeroize_test
AREION_PQ_FORCE_TIER=avx512   ./areion_pq_test && AREION_PQ_FORCE_TIER=avx512   ./areion_pq_zeroize_test
AREION_PQ_FORCE_TIER=arm64    ./areion_pq_test && AREION_PQ_FORCE_TIER=arm64    ./areion_pq_zeroize_test

# Benchmark individual tiers:
./areion_pq_test --bench --tier=purec
./areion_pq_test --bench --tier=aesni
./areion_pq_test --bench --tier=vex
./areion_pq_test --bench --tier=vaesavx2
./areion_pq_test --bench --tier=avx512
./areion_pq_test --bench --tier=arm64
```

### 3. Build & Test with CMake (Linux, macOS, and Windows MSVC)
```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DAREION_C_DIR=../areion-c
cmake --build build
ctest --test-dir build --output-on-failure
```

### 4. Reproduce Upstream Reference Baselines (`liboqs`, `faest-ref`, `cloudflare/circl`)
To benchmark the upstream NIST FIPS 205 (SLH-DSA-SHA2 / SHAKE) and FAEST reference implementations in an isolated temporary directory without modifying this repository:
```bash
# 1. C FIPS 205 SLH-DSA (open-quantum-safe/liboqs with OpenSSL & native SIMD):
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs
cmake -S /tmp/liboqs -B /tmp/liboqs/build -DCMAKE_BUILD_TYPE=Release \
  -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=native -DOQS_USE_OPENSSL=ON
cmake --build /tmp/liboqs/build --target speed_sig -j
/tmp/liboqs/build/tests/speed_sig SLH_DSA_PURE_SHA2_128F
/tmp/liboqs/build/tests/speed_sig SLH_DSA_PURE_SHAKE_128F
/tmp/liboqs/build/tests/speed_sig SLH_DSA_PURE_SHA2_256F
/tmp/liboqs/build/tests/speed_sig SLH_DSA_PURE_SHAKE_256F

# 2. Official C FAEST (faest-sign/faest-ref with native AES/PCLMUL/SHA3):
git clone --depth 1 https://github.com/faest-sign/faest-ref.git /tmp/faest-ref
meson setup /tmp/faest-ref/build /tmp/faest-ref -Dbuildtype=release -Dc_args="-O3 -march=native"
ninja -C /tmp/faest-ref/build

# 3. Go FIPS 205 SLH-DSA (cloudflare/circl/sign/slhdsa):
mkdir -p /tmp/pq_ref_go && cd /tmp/pq_ref_go
go mod init pq_ref_go && go get github.com/cloudflare/circl@latest
go test -run=^none -bench=. -benchtime=500ms github.com/cloudflare/circl/sign/slhdsa
rm -rf /tmp/liboqs /tmp/faest-ref /tmp/pq_ref_go
```

---

## Usage Example

```c
#include "areion_pq.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    uint8_t faest_seed[AREION_PQ_FAEST128_SEED_SIZE] = {0};
    uint8_t faest_pk[AREION_PQ_FAEST128_PK_SIZE];
    uint8_t faest_sk[AREION_PQ_FAEST128_SK_SIZE];
    uint8_t faest_sig[AREION_PQ_FAEST128F_SIG_SIZE];
    uint8_t faest_asura_pk[AREION_PQ_FAEST_ASURA128_PK_SIZE];
    uint8_t faest_asura_sk[AREION_PQ_FAEST_ASURA128_SK_SIZE];
    uint8_t faest_asura_sig[AREION_PQ_FAEST_ASURA128F_SIG_SIZE];
    uint8_t slh_seed[AREION_PQ_SLHDSA128_SEED_SIZE] = {0};
    uint8_t slh_pk[AREION_PQ_SLHDSA128_PK_SIZE];
    uint8_t slh_sk[AREION_PQ_SLHDSA128_SK_SIZE];
    uint8_t slh_sig[AREION_PQ_SLHDSA128F_SIG_SIZE];
    uint8_t slh_asura_pk[AREION_PQ_SLHDSA_ASURA128_PK_SIZE];
    uint8_t slh_asura_sk[AREION_PQ_SLHDSA_ASURA128_SK_SIZE];
    uint8_t slh_asura_sig[AREION_PQ_SLHDSA_ASURA128F_SIG_SIZE];
    uint8_t shared_secret[AREION_PQ_HPKE_SHARED_SIZE] = {0x42};
    const uint8_t msg[] = "post-quantum authenticated message";
    const uint8_t info[] = "areion-pq-hpke-context";
    const uint8_t ad[] = "associated-header";
    uint8_t ct[sizeof(msg) - 1U];
    uint8_t pt[sizeof(msg) - 1U];
    uint8_t tag[AREION_PQ_ASURA_SIV_TAG_SIZE];
    int ok_faest, ok_faest_asura, ok_slh, ok_slh_asura, ok_hpke, ok_hpke_asura;

    /* 0. Optional FIPS 140-3 Cryptographic Algorithm Self-Test (CAST) */
    if (areion_pq_selftest() != 0) {
        return 1;
    }

    /* 1. Track 1: FAEST-Areion-128f & FAEST-ASURA-128f zero-knowledge signatures */
    areion_pq_faest_keygen128f(faest_pk, faest_sk, faest_seed);
    areion_pq_faest_sign128f(faest_sig, faest_sk, msg, sizeof(msg) - 1U, NULL);
    ok_faest = areion_pq_faest_verify128f(faest_pk, msg, sizeof(msg) - 1U, faest_sig);

    areion_pq_faest_asura_keygen128f(faest_asura_pk, faest_asura_sk, faest_seed);
    areion_pq_faest_asura_sign128f(faest_asura_sig, faest_asura_sk, msg, sizeof(msg) - 1U, NULL);
    ok_faest_asura = areion_pq_faest_asura_verify128f(faest_asura_pk, msg, sizeof(msg) - 1U, faest_asura_sig);

    /* 2. Track 2: SLH-DSA-Areion-128f & SLH-DSA-ASURA-128f stateless hash-based signatures */
    areion_pq_slhdsa_keygen128f(slh_pk, slh_sk, slh_seed);
    areion_pq_slhdsa_sign128f(slh_sig, slh_sk, msg, sizeof(msg) - 1U, NULL);
    ok_slh = areion_pq_slhdsa_verify128f(slh_pk, msg, sizeof(msg) - 1U, slh_sig);

    areion_pq_slhdsa_asura_keygen128f(slh_asura_pk, slh_asura_sk, slh_seed);
    areion_pq_slhdsa_asura_sign128f(slh_asura_sig, slh_asura_sk, msg, sizeof(msg) - 1U, NULL);
    ok_slh_asura = areion_pq_slhdsa_asura_verify128f(slh_asura_pk, msg, sizeof(msg) - 1U, slh_asura_sig);

    /* 3. Track 3: Deterministic HPKE-Areion (TEM2-SIV) & HPKE-ASURA (ASURA-SIV) */
    areion_pq_hpke_seal_det(
        ct, tag, shared_secret,
        info, sizeof(info) - 1U, 0ULL,
        ad, sizeof(ad) - 1U,
        msg, sizeof(msg) - 1U);
    ok_hpke = areion_pq_hpke_open_det(
        pt, shared_secret,
        info, sizeof(info) - 1U, 0ULL,
        ad, sizeof(ad) - 1U,
        ct, sizeof(ct), tag);

    areion_pq_hpke_asura_seal_det(
        ct, tag, shared_secret,
        info, sizeof(info) - 1U, 1ULL,
        ad, sizeof(ad) - 1U,
        msg, sizeof(msg) - 1U);
    ok_hpke_asura = areion_pq_hpke_asura_open_det(
        pt, shared_secret,
        info, sizeof(info) - 1U, 1ULL,
        ad, sizeof(ad) - 1U,
        ct, sizeof(ct), tag);

    printf("Active tier: %s | FAEST: %d/%d | SLH-DSA: %d/%d | HPKE: %d/%d\n",
           areion_pq_tier(), ok_faest, ok_faest_asura, ok_slh, ok_slh_asura,
           ok_hpke, ok_hpke_asura && (memcmp(pt, msg, sizeof(pt)) == 0));

    /* 4. Scrub sensitive secret keys and plaintext before returning */
    areion_pq_zeroize(faest_sk, sizeof(faest_sk));
    areion_pq_zeroize(faest_asura_sk, sizeof(faest_asura_sk));
    areion_pq_zeroize(slh_sk, sizeof(slh_sk));
    areion_pq_zeroize(slh_asura_sk, sizeof(slh_asura_sk));
    areion_pq_zeroize(shared_secret, sizeof(shared_secret));
    areion_pq_zeroize(pt, sizeof(pt));
    return (ok_faest == 1 && ok_faest_asura == 1 &&
            ok_slh == 1 && ok_slh_asura == 1 &&
            ok_hpke == 1 && ok_hpke_asura == 1) ? 0 : 1;
}
```

---

## References

1. **Areion: Highly-Efficient Permutations and Its Applications to Hash Functions for Short Input**
   Takanori Isobe, Ryoma Ito, Fukang Liu, Kazuhiko Minematsu, Motoki Nakahashi, Kosei Sakamoto, Rentaro Shiba.
   *IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES)*, Volume 2023, Issue 2, pp. 115–154, [doi:10.46586/tches.v2023.i2.115-154](https://doi.org/10.46586/tches.v2023.i2.115-154); extended version [IACR ePrint 2023/794](https://eprint.iacr.org/2023/794).

2. **Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures from VOLE-in-the-Head (FAEST)**
   Carsten Baum, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Emmanuela Orsini, Lawrence Roy, Peter Scholl.
   *CRYPTO 2023*, Part V, Lecture Notes in Computer Science, vol. 14085, pp. 581–615, [doi:10.1007/978-3-031-38554-4_19](https://doi.org/10.1007/978-3-031-38554-4_19), [IACR ePrint 2023/996](https://eprint.iacr.org/2023/996).

3. **QuickSilver: Efficient and Affordable Zero-Knowledge Proofs for Circuits and Polynomials over Any Field**
   Kang Yang, Pratik Sarkar, Chenkai Weng, Xiao Wang.
   *ACM CCS 2021*, pp. 2986–3001, [doi:10.1145/3460120.3484556](https://doi.org/10.1145/3460120.3484556), [IACR ePrint 2021/076](https://eprint.iacr.org/2021/076).

4. **Stateless Hash-Based Digital Signature Standard (SLH-DSA)**
   National Institute of Standards and Technology (NIST).
   *Federal Information Processing Standards Publication 205 (FIPS 205)*, August 2024, [doi:10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205).

5. **Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)**
   National Institute of Standards and Technology (NIST).
   *Federal Information Processing Standards Publication 203 (FIPS 203)*, August 2024, [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203).

6. **How to Build Pseudorandom Functions from Public Random Permutations (SoEM22)**
   Yu Long Chen, Eran Lambooij, Bart Mennink.
   *CRYPTO 2019*, Part I, LNCS vol. 11692, pp. 266–293, [IACR ePrint 2019/554](https://eprint.iacr.org/2019/554).

7. **Tweaking Even-Mansour Ciphers**
   Benoît Cogliati, Rodolphe Lampe, Yannick Seurin, *CRYPTO 2015*, Part I, LNCS vol. 9215, pp. 189–208; and Avijit Dutta, **Minimizing the Two-Round Tweakable Even-Mansour Cipher**, *ASIACRYPT 2020*, Part I, LNCS vol. 12491, pp. 601–629.

8. **ASURA: An Efficient Large-State Tweakable Block Cipher for ARM Environment**
   Atsushi Tanaka, Rentaro Shiba, Kosei Sakamoto, Mostafizar Rahman, Takuro Shiraya, Takanori Isobe.
   *Progress in Cryptology — INDOCRYPT 2024*, Lecture Notes in Computer Science, vol. 15495, pp. 143–164, Springer (2025), [doi:10.1007/978-3-031-80308-6_7](https://doi.org/10.1007/978-3-031-80308-6_7).

---

## Release Verification

Release tags, commits, and `SHA256SUMS` manifests (`SHA256SUMS.sig`) are signed with the project Ed25519 signing key:

- **Public key:** `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F andrew@encloud.blue`
- **Fingerprint:** `SHA256:Fo2/bsjgnGr4KtJZgr83Q4NE/ZGeY7dTOx7vzukqvAo`

```sh
printf 'andrew@encloud.blue ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F\n' > /tmp/areion-pq-c-allowed-signers
git -c gpg.ssh.allowedSignersFile=/tmp/areion-pq-c-allowed-signers verify-tag <tag>
ssh-keygen -Y verify -f /tmp/areion-pq-c-allowed-signers -I andrew@encloud.blue -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check SHA256SUMS
```

---

## License

Dual-licensed under either:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

Copyright (c) 2026 Andrey Kuvshinov.
