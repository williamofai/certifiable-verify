/**
 * @file cv_hash.h
 * @brief Deterministic hashing functions
 * @traceability CV-MATH-001 Appendix A
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#ifndef CV_HASH_H
#define CV_HASH_H

#include "cv_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*============================================================================
 * Domain Separation Tags
 * @traceability CV-MATH-001 Appendix A
 *============================================================================*/

#define CV_TAG_BATCH           "CT:BATCH:v1"
#define CV_TAG_MERKLE          "CT:MERKLE:v1"
#define CV_TAG_TRAINING_GEN    "CT:TRAINING:GENESIS:v1"
#define CV_TAG_TRAINING_STEP   "CT:TRAINING:STEP:v1"
#define CV_TAG_TRAINING        "CT:TRAINING:v1"
#define CV_TAG_QUANT_CERT      "CQ:CERT:v1"
#define CV_TAG_MANIFEST        "CD:MANIFEST:v1"
#define CV_TAG_ATTEST          "CD:ATTEST:v1"
#define CV_TAG_PREDICTIONS     "CI:PREDICTIONS:v1"
#define CV_TAG_LEDGER_GENESIS  "CM:LEDGER:GENESIS:v1"
#define CV_TAG_LEDGER_ENTRY    "CM:LEDGER:ENTRY:v1"
#define CV_TAG_LEDGER          "CM:LEDGER:v1"
#define CV_TAG_REPORT          "CV:REPORT:v1"

/*============================================================================
 * Core Hash Functions
 *============================================================================*/

/**
 * @brief Compute SHA-256 hash
 * @traceability CV-MATH-001 §1.5
 */
cv_result_t cv_sha256(const uint8_t *data, size_t len,
                      uint8_t hash_out[32],
                      cv_fault_flags_t *faults);

/**
 * @brief Compute SHA-256 with domain separation tag
 * @traceability CV-MATH-001 Appendix A
 */
cv_result_t cv_sha256_tagged(const char *tag,
                              const uint8_t *data, size_t len,
                              uint8_t hash_out[32],
                              cv_fault_flags_t *faults);

/*============================================================================
 * Merkle Tree Functions
 * @traceability CV-MATH-001 §3.3
 *============================================================================*/

/**
 * @brief Compute Merkle root from leaf hashes
 */
cv_result_t cv_merkle_root(const uint8_t (*leaves)[32], uint32_t count,
                           uint8_t root_out[32],
                           cv_fault_flags_t *faults);

/*============================================================================
 * Comparison Functions
 *============================================================================*/

/**
 * @brief Constant-time hash comparison
 */
bool cv_hash_equal(const uint8_t a[32], const uint8_t b[32]);

/**
 * @brief Copy hash
 */
void cv_hash_copy(uint8_t dst[32], const uint8_t src[32]);

/**
 * @brief Zero hash
 */
void cv_hash_zero(uint8_t hash[32]);

/*============================================================================
 * Utility Functions
 *============================================================================*/

/**
 * @brief Convert hash to hex string
 * @param hash Input hash (32 bytes)
 * @param hex_out Output hex string (65 bytes including null terminator)
 */
void cv_hash_to_hex(const uint8_t hash[32], char hex_out[65]);

#ifdef __cplusplus
}
#endif

#endif /* CV_HASH_H */
