/**
 * @file ledger.c
 * @brief Ledger chain verification implementation
 * @traceability CV-MATH-001 S8
 *
 * Verifies the integrity of the monitoring audit trail from certifiable-monitor.
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include "cv_serialize.h"
#include <string.h>

/*============================================================================
 * Ledger Entry Structure (matches certifiable-monitor)
 *============================================================================*/

/**
 * @brief Ledger entry header
 * @traceability CM-MATH-001 S6
 */
typedef struct {
    uint64_t seq;               /**< Sequence number */
    uint64_t window_id;         /**< Window identifier */
    uint32_t event_type;        /**< Event type code */
    uint32_t payload_len;       /**< Payload length in bytes */
    uint64_t time_tick;         /**< Timestamp */
} cv_ledger_header_t;

/**
 * @brief Complete ledger entry
 */
typedef struct {
    cv_ledger_header_t hdr;
    const uint8_t *payload;     /**< Payload bytes (may be NULL if len=0) */
} cv_ledger_entry_t;

/**
 * @brief Ledger verification input structure
 */
typedef struct {
    const uint8_t *bundle_root;         /**< Bundle attestation root R */
    const uint8_t *policy_hash;         /**< Policy hash H_P */
    const cv_ledger_entry_t *entries;   /**< Array of ledger entries */
    uint32_t entry_count;               /**< Number of entries */
    const uint8_t *L_n_expected;        /**< Expected final digest */
} cv_ledger_input_t;

/*============================================================================
 * Genesis Hash
 * @traceability CV-MATH-001 S8.3
 *
 * L0 = H("CM:LEDGER:GENESIS:v1" || R || H_P)
 *============================================================================*/

cv_result_t cv_compute_genesis(const uint8_t bundle_root[32],
                                const uint8_t policy_hash[32],
                                uint8_t L0_out[32],
                                cv_fault_flags_t *faults)
{
    uint8_t preimage[128];
    cv_buffer_t buf;

    if (!bundle_root || !policy_hash || !L0_out || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_LEDGER_GENESIS);
    cv_buffer_append_hash(&buf, bundle_root);
    cv_buffer_append_hash(&buf, policy_hash);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, L0_out, faults);
}

/*============================================================================
 * Entry Hash
 * @traceability CV-MATH-001 S8.4
 *
 * e_t = H("CM:LEDGER:ENTRY:v1" || serialize(E_t))
 *============================================================================*/

cv_result_t cv_hash_ledger_entry(const cv_ledger_entry_t *entry,
                                  uint8_t hash_out[32],
                                  cv_fault_flags_t *faults)
{
    uint8_t preimage[4096];
    cv_buffer_t buf;

    if (!entry || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    /* Check payload fits in buffer */
    if (entry->hdr.payload_len > sizeof(preimage) - 128) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_LEDGER_ENTRY);

    /* Serialize header */
    cv_buffer_append_u64(&buf, entry->hdr.seq);
    cv_buffer_append_u64(&buf, entry->hdr.window_id);
    cv_buffer_append_u32(&buf, entry->hdr.event_type);
    cv_buffer_append_u32(&buf, entry->hdr.payload_len);
    cv_buffer_append_u64(&buf, entry->hdr.time_tick);

    /* Serialize payload */
    if (entry->hdr.payload_len > 0 && entry->payload) {
        cv_buffer_append(&buf, entry->payload, entry->hdr.payload_len);
    }

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

/*============================================================================
 * Chain Extension
 * @traceability CV-MATH-001 S8.5
 *
 * L_t = H("CM:LEDGER:v1" || L_{t-1} || e_t)
 *============================================================================*/

cv_result_t cv_extend_chain(const uint8_t L_prev[32],
                             const uint8_t entry_hash[32],
                             uint8_t L_next[32],
                             cv_fault_flags_t *faults)
{
    uint8_t preimage[128];
    cv_buffer_t buf;

    if (!L_prev || !entry_hash || !L_next || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_LEDGER);
    cv_buffer_append_hash(&buf, L_prev);
    cv_buffer_append_hash(&buf, entry_hash);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, L_next, faults);
}

/*============================================================================
 * Ledger Chain Verification
 * @traceability CV-MATH-001 S8.6, S8.8
 *============================================================================*/

cv_result_t cv_verify_ledger_chain(const cv_ledger_input_t *input,
                                    cv_stage_result_t *result,
                                    cv_fault_flags_t *faults)
{
    uint8_t L[32];
    uint8_t entry_hash[32];
    uint64_t prev_seq;
    uint32_t t;
    cv_result_t rc;

    if (!input || !result || !faults) {
        return CV_ERR_NULL;
    }

    if (!input->bundle_root || !input->policy_hash || !input->L_n_expected) {
        return CV_ERR_NULL;
    }

    /* Initialize result */
    result->stage = CV_STAGE_MONITOR;
    result->valid = false;
    result->evidence.chain.type = CV_EVIDENCE_CHAIN;
    result->evidence.chain.length = input->entry_count;
    result->evidence.chain.verified = 0;
    result->evidence.chain.first_failure = 0;
    result->evidence.chain.all_valid = false;

    /* Compute genesis */
    rc = cv_compute_genesis(input->bundle_root, input->policy_hash, L, faults);
    if (rc != CV_OK) {
        return rc;
    }

    /* Verify chain */
    prev_seq = 0;

    for (t = 0; t < input->entry_count; t++) {
        const cv_ledger_entry_t *entry = &input->entries[t];

        /* Check sequence monotonicity (tamper detection) */
        if (t > 0 && entry->hdr.seq <= prev_seq) {
            /* Reordering detected */
            result->evidence.chain.first_failure = t;
            result->evidence.chain.verified = t;
            faults->domain = 1;
            return CV_ERR_VERIFY;
        }
        prev_seq = entry->hdr.seq;

        /* Compute entry hash */
        rc = cv_hash_ledger_entry(entry, entry_hash, faults);
        if (rc != CV_OK) {
            result->evidence.chain.first_failure = t;
            result->evidence.chain.verified = t;
            return rc;
        }

        /* Extend chain */
        rc = cv_extend_chain(L, entry_hash, L, faults);
        if (rc != CV_OK) {
            result->evidence.chain.first_failure = t;
            result->evidence.chain.verified = t;
            return rc;
        }

        result->evidence.chain.verified = t + 1;
    }

    /* Compare final digest */
    result->evidence.chain.all_valid = cv_hash_equal(L, input->L_n_expected);
    result->valid = result->evidence.chain.all_valid;

    if (!result->valid) {
        result->evidence.chain.first_failure = input->entry_count;
    }

    return CV_OK;
}

/*============================================================================
 * Tamper Detection Helpers
 * @traceability CV-MATH-001 S8.7
 *============================================================================*/

/**
 * @brief Tamper type enumeration
 */
typedef enum {
    CV_TAMPER_NONE = 0,         /**< No tampering detected */
    CV_TAMPER_TRUNCATION,       /**< Entries missing from end */
    CV_TAMPER_MODIFICATION,     /**< Entry content modified */
    CV_TAMPER_REORDERING,       /**< Entries out of sequence order */
    CV_TAMPER_INSERTION         /**< Extra entries inserted */
} cv_tamper_type_t;

/**
 * @brief Detect type of tampering from verification failure
 *
 * @param result Verification result with failure information
 * @param expected_count Expected number of entries
 * @return Tamper type
 */
cv_tamper_type_t cv_detect_tamper_type(const cv_stage_result_t *result,
                                        uint32_t expected_count)
{
    if (!result) {
        return CV_TAMPER_NONE;
    }

    if (result->valid) {
        return CV_TAMPER_NONE;
    }

    /* Check truncation */
    if (result->evidence.chain.length < expected_count) {
        return CV_TAMPER_TRUNCATION;
    }

    /* Check insertion */
    if (result->evidence.chain.length > expected_count) {
        return CV_TAMPER_INSERTION;
    }

    /* Check if failure was due to sequence (reordering) */
    if (result->evidence.chain.first_failure < result->evidence.chain.length) {
        return CV_TAMPER_MODIFICATION;
    }

    /* Final hash mismatch - content was modified */
    return CV_TAMPER_MODIFICATION;
}

/*============================================================================
 * Single Entry Verification (for incremental checking)
 *============================================================================*/

/**
 * @brief Verify a single ledger entry extends the chain correctly
 *
 * @param L_prev Previous chain digest
 * @param entry Entry to verify
 * @param L_expected Expected resulting digest
 * @param faults Fault flags
 * @return true if entry correctly extends chain
 */
bool cv_verify_single_entry(const uint8_t L_prev[32],
                            const cv_ledger_entry_t *entry,
                            const uint8_t L_expected[32],
                            cv_fault_flags_t *faults)
{
    uint8_t entry_hash[32];
    uint8_t L_computed[32];
    cv_result_t rc;

    if (!L_prev || !entry || !L_expected || !faults) {
        return false;
    }

    /* Compute entry hash */
    rc = cv_hash_ledger_entry(entry, entry_hash, faults);
    if (rc != CV_OK) {
        return false;
    }

    /* Extend chain */
    rc = cv_extend_chain(L_prev, entry_hash, L_computed, faults);
    if (rc != CV_OK) {
        return false;
    }

    return cv_hash_equal(L_computed, L_expected);
}
