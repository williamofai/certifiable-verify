/**
 * @file training.c
 * @brief Training proof verification implementation
 * @traceability CV-MATH-001 S4
 *
 * Verifies that the sequence of weight updates is internally consistent.
 * Uses the same chain pattern as ledger verification.
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include "cv_serialize.h"
#include <string.h>

/*============================================================================
 * Training Step Structure
 * @traceability CV-MATH-001 S4.2
 *============================================================================*/

typedef struct {
    uint32_t epoch;
    uint32_t batch_idx;
    int32_t loss_q16;                   /**< Loss in Q16.16 */
    uint8_t weights_hash[32];           /**< H(W) after this step */
} cv_training_step_t;

/*============================================================================
 * Training Proof Structure
 * @traceability CV-MATH-001 S4.2
 *============================================================================*/

typedef struct {
    uint8_t initial_weights_hash[32];   /**< H(W0) */
    uint8_t data_root[32];              /**< M_data binding */
    uint8_t hyperparams_hash[32];       /**< H(hyperparameters) */
    uint32_t epochs;
    uint32_t batches_per_epoch;
    const cv_training_step_t *steps;    /**< One per (epoch, batch) */
    uint32_t step_count;
    uint8_t final_weights_hash[32];     /**< H(W_final) */
    uint8_t proof_hash[32];             /**< H(entire proof) - H_train */
} cv_training_proof_t;

/*============================================================================
 * Step Hash Function
 * @traceability CV-MATH-001 S4.3
 *
 * H_step(step) = H("CT:TRAINING:STEP:v1" || epoch || batch_idx || loss || weights_hash)
 *============================================================================*/

cv_result_t cv_hash_training_step(const cv_training_step_t *step,
                                   uint8_t hash_out[32],
                                   cv_fault_flags_t *faults)
{
    uint8_t preimage[128];
    cv_buffer_t buf;

    if (!step || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_TRAINING_STEP);
    cv_buffer_append_u32(&buf, step->epoch);
    cv_buffer_append_u32(&buf, step->batch_idx);
    cv_buffer_append_i32(&buf, step->loss_q16);
    cv_buffer_append_hash(&buf, step->weights_hash);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

/*============================================================================
 * Genesis Hash (Training Chain)
 * @traceability CV-MATH-001 S4.4
 *
 * C0 = H("CT:TRAINING:GENESIS:v1" || initial_weights_hash || data_root || hyperparams_hash)
 *============================================================================*/

cv_result_t cv_compute_training_genesis(const uint8_t initial_weights_hash[32],
                                         const uint8_t data_root[32],
                                         const uint8_t hyperparams_hash[32],
                                         uint8_t C0_out[32],
                                         cv_fault_flags_t *faults)
{
    uint8_t preimage[128];
    cv_buffer_t buf;

    if (!initial_weights_hash || !data_root || !hyperparams_hash || !C0_out || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_TRAINING_GEN);
    cv_buffer_append_hash(&buf, initial_weights_hash);
    cv_buffer_append_hash(&buf, data_root);
    cv_buffer_append_hash(&buf, hyperparams_hash);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, C0_out, faults);
}

/*============================================================================
 * Chain Extension (Training)
 * @traceability CV-MATH-001 S4.4
 *
 * C_t = H("CT:TRAINING:v1" || C_{t-1} || H_step(step_t))
 *============================================================================*/

cv_result_t cv_extend_training_chain(const uint8_t C_prev[32],
                                      const uint8_t step_hash[32],
                                      uint8_t C_next[32],
                                      cv_fault_flags_t *faults)
{
    uint8_t preimage[128];
    cv_buffer_t buf;

    if (!C_prev || !step_hash || !C_next || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_TRAINING);
    cv_buffer_append_hash(&buf, C_prev);
    cv_buffer_append_hash(&buf, step_hash);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, C_next, faults);
}

/*============================================================================
 * Training Proof Verification (Hash-Only Mode)
 * @traceability CV-MATH-001 S4.5, S4.6
 *
 * Verifies the training proof chain without replaying training.
 *============================================================================*/

cv_result_t cv_verify_training_hash(const cv_training_proof_t *proof,
                                     const uint8_t H_train_expected[32],
                                     cv_stage_result_t *result,
                                     cv_fault_flags_t *faults)
{
    uint8_t C[32];
    uint8_t step_hash[32];
    uint32_t t;
    cv_result_t rc;

    if (!proof || !H_train_expected || !result || !faults) {
        return CV_ERR_NULL;
    }

    if (!proof->steps && proof->step_count > 0) {
        return CV_ERR_NULL;
    }

    /* Initialize result */
    result->stage = CV_STAGE_TRAINING;
    result->valid = false;
    result->evidence.chain.type = CV_EVIDENCE_CHAIN;
    result->evidence.chain.length = proof->step_count;
    result->evidence.chain.verified = 0;
    result->evidence.chain.first_failure = 0;
    result->evidence.chain.all_valid = false;

    /* Compute genesis */
    rc = cv_compute_training_genesis(proof->initial_weights_hash,
                                      proof->data_root,
                                      proof->hyperparams_hash,
                                      C, faults);
    if (rc != CV_OK) {
        return rc;
    }

    /* Verify chain */
    for (t = 0; t < proof->step_count; t++) {
        const cv_training_step_t *step = &proof->steps[t];

        /* Verify step ordering */
        if (t > 0) {
            const cv_training_step_t *prev = &proof->steps[t - 1];
            
            /* Check epoch/batch monotonicity */
            uint64_t prev_idx = (uint64_t)prev->epoch * proof->batches_per_epoch + prev->batch_idx;
            uint64_t curr_idx = (uint64_t)step->epoch * proof->batches_per_epoch + step->batch_idx;
            
            if (curr_idx <= prev_idx) {
                result->evidence.chain.first_failure = t;
                result->evidence.chain.verified = t;
                faults->domain = 1;
                return CV_ERR_VERIFY;
            }
        }

        /* Compute step hash */
        rc = cv_hash_training_step(step, step_hash, faults);
        if (rc != CV_OK) {
            result->evidence.chain.first_failure = t;
            result->evidence.chain.verified = t;
            return rc;
        }

        /* Extend chain */
        rc = cv_extend_training_chain(C, step_hash, C, faults);
        if (rc != CV_OK) {
            result->evidence.chain.first_failure = t;
            result->evidence.chain.verified = t;
            return rc;
        }

        result->evidence.chain.verified = t + 1;
    }

    /* Verify final weights hash matches last step */
    if (proof->step_count > 0) {
        const cv_training_step_t *last_step = &proof->steps[proof->step_count - 1];
        if (!cv_hash_equal(last_step->weights_hash, proof->final_weights_hash)) {
            result->evidence.chain.first_failure = proof->step_count;
            faults->domain = 1;
            return CV_ERR_VERIFY;
        }
    }

    /* Compare against expected proof hash */
    result->evidence.chain.all_valid = cv_hash_equal(C, H_train_expected);
    result->valid = result->evidence.chain.all_valid;

    if (!result->valid) {
        result->evidence.chain.first_failure = proof->step_count;
    }

    return CV_OK;
}

/*============================================================================
 * Training Step Verification Helpers
 *============================================================================*/

/**
 * @brief Verify a single training step extends the chain correctly
 *
 * @param C_prev Previous chain state
 * @param step Step to verify
 * @param C_expected Expected resulting chain state
 * @param faults Fault flags
 * @return true if step correctly extends chain
 */
bool cv_verify_single_training_step(const uint8_t C_prev[32],
                                     const cv_training_step_t *step,
                                     const uint8_t C_expected[32],
                                     cv_fault_flags_t *faults)
{
    uint8_t step_hash[32];
    uint8_t C_computed[32];
    cv_result_t rc;

    if (!C_prev || !step || !C_expected || !faults) {
        return false;
    }

    /* Compute step hash */
    rc = cv_hash_training_step(step, step_hash, faults);
    if (rc != CV_OK) {
        return false;
    }

    /* Extend chain */
    rc = cv_extend_training_chain(C_prev, step_hash, C_computed, faults);
    if (rc != CV_OK) {
        return false;
    }

    return cv_hash_equal(C_computed, C_expected);
}

/**
 * @brief Compute the expected number of training steps
 *
 * @param epochs Number of epochs
 * @param batches_per_epoch Batches per epoch
 * @return Total step count
 */
uint32_t cv_expected_step_count(uint32_t epochs, uint32_t batches_per_epoch)
{
    return epochs * batches_per_epoch;
}

/**
 * @brief Get step index from epoch and batch
 *
 * @param epoch Epoch number
 * @param batch_idx Batch index within epoch
 * @param batches_per_epoch Batches per epoch
 * @return Linear step index
 */
uint32_t cv_step_index(uint32_t epoch, uint32_t batch_idx, uint32_t batches_per_epoch)
{
    return epoch * batches_per_epoch + batch_idx;
}

/*============================================================================
 * Loss Trajectory Verification (Optional)
 *============================================================================*/

/**
 * @brief Check if loss is monotonically decreasing (with tolerance)
 *
 * This is an optional sanity check - training loss should generally decrease.
 * Returns the number of steps where loss increased.
 *
 * @param steps Array of training steps
 * @param step_count Number of steps
 * @param tolerance_q16 Allowed increase in Q16.16 (e.g., 0x1000 = 0.0625)
 * @return Number of steps with unexpected loss increase
 */
uint32_t cv_check_loss_trajectory(const cv_training_step_t *steps,
                                   uint32_t step_count,
                                   int32_t tolerance_q16)
{
    uint32_t violations = 0;
    uint32_t t;

    if (!steps || step_count < 2) {
        return 0;
    }

    for (t = 1; t < step_count; t++) {
        int32_t delta = steps[t].loss_q16 - steps[t - 1].loss_q16;
        if (delta > tolerance_q16) {
            violations++;
        }
    }

    return violations;
}
