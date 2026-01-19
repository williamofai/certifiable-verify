/**
 * @file provenance.c
 * @brief Data provenance verification implementation
 * @traceability CV-MATH-001 §3
 *
 * Verifies that the Merkle root M_data correctly commits to all training batches.
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include "cv_serialize.h"
#include <string.h>

/*============================================================================
 * Batch Hash Function
 * @traceability CV-MATH-001 §3.2
 *
 * H_batch(B) = H("CT:BATCH:v1" || epoch || batch_idx || sample_count || samples)
 *============================================================================*/

cv_result_t cv_hash_batch(uint32_t epoch,
                          uint32_t batch_idx,
                          uint32_t sample_count,
                          const uint8_t *samples,
                          size_t samples_len,
                          uint8_t hash_out[32],
                          cv_fault_flags_t *faults)
{
    /* Max buffer: tag(11) + epoch(4) + batch_idx(4) + count(4) + samples */
    uint8_t preimage[32 + 4096]; /* Static buffer for small batches */
    cv_buffer_t buf;
    size_t tag_len;

    if (!samples || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    tag_len = strlen(CV_TAG_BATCH);

    /* Check buffer capacity */
    if (tag_len + 12 + samples_len > sizeof(preimage)) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_BATCH);
    cv_buffer_append_u32(&buf, epoch);
    cv_buffer_append_u32(&buf, batch_idx);
    cv_buffer_append_u32(&buf, sample_count);
    cv_buffer_append(&buf, samples, samples_len);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

/*============================================================================
 * Data Provenance Verification
 * @traceability CV-MATH-001 §3.4, §3.5
 *
 * VALID_DATA(data_artifacts) ≡
 *     let batches = data_artifacts.batches
 *     let n = |batches|
 *     let h[i] = H_batch(batches[i]) for i ∈ [0, n)
 *     let M_computed = MerkleRoot(h[0], ..., h[n-1])
 *     return (M_computed == data_artifacts.M_data)
 *============================================================================*/

/**
 * @brief Verify data provenance from pre-computed batch hashes
 *
 * This is the primary verification function when batch hashes are already
 * available (e.g., loaded from artifacts).
 *
 * @param batch_hashes Array of 32-byte batch hashes
 * @param batch_count Number of batches
 * @param M_data_expected Expected Merkle root (from artifacts)
 * @param result Output stage result
 * @param faults Fault flags
 * @return CV_OK if verification successful
 */
cv_result_t cv_verify_data_from_hashes(const uint8_t (*batch_hashes)[32],
                                        uint32_t batch_count,
                                        const uint8_t M_data_expected[32],
                                        cv_stage_result_t *result,
                                        cv_fault_flags_t *faults)
{
    uint8_t M_computed[32];
    cv_result_t rc;

    if (!batch_hashes || !M_data_expected || !result || !faults) {
        return CV_ERR_NULL;
    }

    /* Initialize result */
    result->stage = CV_STAGE_DATA;
    result->valid = false;
    result->evidence.hash.type = CV_EVIDENCE_HASH;
    cv_hash_copy(result->evidence.hash.expected, M_data_expected);
    cv_hash_zero(result->evidence.hash.computed);
    result->evidence.hash.match = false;

    if (batch_count == 0) {
        faults->domain = 1;
        return CV_ERR_DOMAIN;
    }

    /* Compute Merkle root */
    rc = cv_merkle_root(batch_hashes, batch_count, M_computed, faults);
    if (rc != CV_OK) {
        return rc;
    }

    /* Compare against expected */
    cv_hash_copy(result->evidence.hash.computed, M_computed);
    result->evidence.hash.match = cv_hash_equal(M_computed, M_data_expected);
    result->valid = result->evidence.hash.match;

    return CV_OK;
}

/**
 * @brief Verify data provenance with full batch verification
 *
 * This function recomputes batch hashes from raw batch data before
 * computing the Merkle root. Used in full replay mode.
 *
 * @param batches Array of batch structures
 * @param batch_count Number of batches
 * @param M_data_expected Expected Merkle root
 * @param result Output stage result
 * @param faults Fault flags
 * @return CV_OK if verification successful
 */
cv_result_t cv_verify_data_full(const cv_batch_info_t *batches,
                                 uint32_t batch_count,
                                 const uint8_t M_data_expected[32],
                                 cv_stage_result_t *result,
                                 cv_fault_flags_t *faults)
{
    /* Static buffer for batch hashes - supports up to 65536 batches */
    static uint8_t batch_hashes[65536][32];
    uint32_t i;
    cv_result_t rc;

    if (!batches || !M_data_expected || !result || !faults) {
        return CV_ERR_NULL;
    }

    if (batch_count == 0) {
        faults->domain = 1;
        return CV_ERR_DOMAIN;
    }

    if (batch_count > 65536) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    /* Compute hash for each batch */
    for (i = 0; i < batch_count; i++) {
        rc = cv_hash_batch(
            batches[i].epoch,
            batches[i].batch_idx,
            batches[i].sample_count,
            batches[i].samples,
            batches[i].samples_len,
            batch_hashes[i],
            faults
        );
        if (rc != CV_OK) {
            return rc;
        }
    }

    /* Verify using computed hashes - cast to const pointer */
    return cv_verify_data_from_hashes((const uint8_t (*)[32])batch_hashes, 
                                       batch_count,
                                       M_data_expected, result, faults);
}

/*============================================================================
 * Merkle Proof Verification (Optional - for partial verification)
 * @traceability CV-MATH-001 §3.3
 *============================================================================*/

/**
 * @brief Verify a Merkle inclusion proof for a single batch
 *
 * @param batch_hash Hash of the batch to verify
 * @param proof Array of sibling hashes (bottom to top)
 * @param proof_len Number of proof elements
 * @param leaf_index Index of the batch in the tree
 * @param M_data_expected Expected Merkle root
 * @param faults Fault flags
 * @return true if proof is valid
 */
bool cv_verify_merkle_proof(const uint8_t batch_hash[32],
                            const uint8_t (*proof)[32],
                            uint32_t proof_len,
                            uint32_t leaf_index,
                            const uint8_t M_data_expected[32],
                            cv_fault_flags_t *faults)
{
    uint8_t current[32];
    uint8_t preimage[64 + 12];
    size_t tag_len;
    uint32_t i;
    uint32_t idx;

    if (!batch_hash || !M_data_expected || !faults) {
        return false;
    }

    if (proof_len > 0 && !proof) {
        return false;
    }

    cv_hash_copy(current, batch_hash);
    tag_len = strlen(CV_TAG_MERKLE);
    idx = leaf_index;

    for (i = 0; i < proof_len; i++) {
        memcpy(preimage, CV_TAG_MERKLE, tag_len);

        if (idx & 1) {
            /* Current is right child */
            cv_hash_copy(preimage + tag_len, proof[i]);
            cv_hash_copy(preimage + tag_len + 32, current);
        } else {
            /* Current is left child */
            cv_hash_copy(preimage + tag_len, current);
            cv_hash_copy(preimage + tag_len + 32, proof[i]);
        }

        cv_sha256(preimage, tag_len + 64, current, faults);
        idx >>= 1;
    }

    return cv_hash_equal(current, M_data_expected);
}
