/**
 * @file quant.c
 * @brief Quantization certificate verification implementation
 * @traceability CV-MATH-001 S5
 *
 * Verifies that the FP32->Q16.16 conversion is within certified error bounds.
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include "cv_serialize.h"
#include <string.h>

/*============================================================================
 * Layer Certificate Structure
 * @traceability CV-MATH-001 S5.2
 *============================================================================*/

typedef struct {
    uint32_t layer_idx;
    uint32_t weight_count;
    int32_t max_error_lsb;              /**< Max |W_fp32 - W_q16| for this layer */
    int32_t mean_error_lsb;             /**< Mean error */
    uint8_t layer_hash[32];             /**< H(W_q16 for this layer) */
} cv_layer_cert_t;

/*============================================================================
 * Quantization Certificate Structure
 * @traceability CV-MATH-001 S5.2
 *============================================================================*/

typedef struct {
    uint8_t input_hash[32];             /**< H(W_fp32) */
    uint8_t output_hash[32];            /**< H(W_q16) */
    uint32_t layer_count;
    const cv_layer_cert_t *layers;      /**< Per-layer certificates */
    int32_t max_error_lsb;              /**< Maximum error in LSBs across all layers */
    uint8_t certificate_hash[32];       /**< H(this certificate) */
} cv_quant_cert_t;

/*============================================================================
 * Certificate Hash Function
 * @traceability CV-MATH-001 S5.3
 *
 * H_cert = H("CQ:CERT:v1" || input_hash || output_hash || layer_count ||
 *            layers[0] || ... || layers[n-1] || max_error_lsb)
 *============================================================================*/

cv_result_t cv_hash_layer_cert(const cv_layer_cert_t *layer,
                                uint8_t hash_out[32],
                                cv_fault_flags_t *faults)
{
    uint8_t preimage[128];
    cv_buffer_t buf;

    if (!layer || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_u32(&buf, layer->layer_idx);
    cv_buffer_append_u32(&buf, layer->weight_count);
    cv_buffer_append_i32(&buf, layer->max_error_lsb);
    cv_buffer_append_i32(&buf, layer->mean_error_lsb);
    cv_buffer_append_hash(&buf, layer->layer_hash);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

cv_result_t cv_compute_certificate_hash(const cv_quant_cert_t *cert,
                                         uint8_t hash_out[32],
                                         cv_fault_flags_t *faults)
{
    uint8_t preimage[4096];
    cv_buffer_t buf;
    uint32_t i;

    if (!cert || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    if (cert->layer_count > 0 && !cert->layers) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_QUANT_CERT);
    cv_buffer_append_hash(&buf, cert->input_hash);
    cv_buffer_append_hash(&buf, cert->output_hash);
    cv_buffer_append_u32(&buf, cert->layer_count);

    /* Append each layer's serialized form */
    for (i = 0; i < cert->layer_count; i++) {
        const cv_layer_cert_t *layer = &cert->layers[i];
        cv_buffer_append_u32(&buf, layer->layer_idx);
        cv_buffer_append_u32(&buf, layer->weight_count);
        cv_buffer_append_i32(&buf, layer->max_error_lsb);
        cv_buffer_append_i32(&buf, layer->mean_error_lsb);
        cv_buffer_append_hash(&buf, layer->layer_hash);
    }

    cv_buffer_append_i32(&buf, cert->max_error_lsb);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

/*============================================================================
 * Error Bound Verification
 * @traceability CV-MATH-001 S5.4
 *
 * VALID_ERROR_BOUND(cert, e_max):
 *     cert.max_error_lsb <= e_max AND
 *     forall l: cert.layers[l].max_error_lsb <= e_max
 *============================================================================*/

bool cv_verify_error_bounds(const cv_quant_cert_t *cert,
                            int32_t max_allowed_error_lsb)
{
    uint32_t i;

    if (!cert) {
        return false;
    }

    /* Check global max error */
    if (cert->max_error_lsb > max_allowed_error_lsb) {
        return false;
    }

    /* Check each layer */
    if (cert->layers) {
        for (i = 0; i < cert->layer_count; i++) {
            if (cert->layers[i].max_error_lsb > max_allowed_error_lsb) {
                return false;
            }
        }
    }

    return true;
}

/*============================================================================
 * Quantization Certificate Verification (Hash-Only Mode)
 * @traceability CV-MATH-001 S5.5, S5.6
 *============================================================================*/

cv_result_t cv_verify_quant_hash(const cv_quant_cert_t *cert,
                                  int32_t max_allowed_error_lsb,
                                  cv_stage_result_t *result,
                                  cv_fault_flags_t *faults)
{
    uint8_t H_computed[32];
    cv_result_t rc;

    if (!cert || !result || !faults) {
        return CV_ERR_NULL;
    }

    /* Initialize result */
    result->stage = CV_STAGE_QUANT;
    result->valid = false;
    result->evidence.hash.type = CV_EVIDENCE_HASH;
    cv_hash_copy(result->evidence.hash.expected, cert->certificate_hash);
    cv_hash_zero(result->evidence.hash.computed);
    result->evidence.hash.match = false;

    /* Recompute certificate hash */
    rc = cv_compute_certificate_hash(cert, H_computed, faults);
    if (rc != CV_OK) {
        return rc;
    }

    cv_hash_copy(result->evidence.hash.computed, H_computed);

    /* Verify hash matches */
    bool hash_valid = cv_hash_equal(H_computed, cert->certificate_hash);

    /* Verify error bounds */
    bool bounds_valid = cv_verify_error_bounds(cert, max_allowed_error_lsb);

    result->evidence.hash.match = hash_valid && bounds_valid;
    result->valid = result->evidence.hash.match;

    return CV_OK;
}

/*============================================================================
 * Quantization Certificate Verification with Detailed Evidence
 *============================================================================*/

typedef struct {
    bool hash_valid;
    bool bounds_valid;
    uint32_t first_layer_violation;     /**< First layer exceeding bounds */
    int32_t max_observed_error;         /**< Maximum error observed */
    uint32_t total_weights;             /**< Total weights across all layers */
} cv_quant_evidence_t;

cv_result_t cv_verify_quant_detailed(const cv_quant_cert_t *cert,
                                      int32_t max_allowed_error_lsb,
                                      cv_quant_evidence_t *evidence,
                                      cv_fault_flags_t *faults)
{
    uint8_t H_computed[32];
    cv_result_t rc;
    uint32_t i;

    if (!cert || !evidence || !faults) {
        return CV_ERR_NULL;
    }

    /* Initialize evidence */
    evidence->hash_valid = false;
    evidence->bounds_valid = true;
    evidence->first_layer_violation = cert->layer_count;
    evidence->max_observed_error = 0;
    evidence->total_weights = 0;

    /* Compute certificate hash */
    rc = cv_compute_certificate_hash(cert, H_computed, faults);
    if (rc != CV_OK) {
        return rc;
    }

    evidence->hash_valid = cv_hash_equal(H_computed, cert->certificate_hash);

    /* Analyze layers */
    if (cert->layers) {
        for (i = 0; i < cert->layer_count; i++) {
            const cv_layer_cert_t *layer = &cert->layers[i];

            evidence->total_weights += layer->weight_count;

            if (layer->max_error_lsb > evidence->max_observed_error) {
                evidence->max_observed_error = layer->max_error_lsb;
            }

            if (layer->max_error_lsb > max_allowed_error_lsb) {
                if (evidence->first_layer_violation == cert->layer_count) {
                    evidence->first_layer_violation = i;
                }
                evidence->bounds_valid = false;
            }
        }
    }

    /* Check global max */
    if (cert->max_error_lsb > max_allowed_error_lsb) {
        evidence->bounds_valid = false;
    }

    if (cert->max_error_lsb > evidence->max_observed_error) {
        evidence->max_observed_error = cert->max_error_lsb;
    }

    return CV_OK;
}

/*============================================================================
 * Input/Output Hash Binding Verification
 *============================================================================*/

/**
 * @brief Verify input hash matches expected FP32 weights hash
 */
bool cv_verify_quant_input_binding(const cv_quant_cert_t *cert,
                                    const uint8_t expected_input_hash[32])
{
    if (!cert || !expected_input_hash) {
        return false;
    }
    return cv_hash_equal(cert->input_hash, expected_input_hash);
}

/**
 * @brief Verify output hash matches expected Q16 weights hash
 */
bool cv_verify_quant_output_binding(const cv_quant_cert_t *cert,
                                     const uint8_t expected_output_hash[32])
{
    if (!cert || !expected_output_hash) {
        return false;
    }
    return cv_hash_equal(cert->output_hash, expected_output_hash);
}

/*============================================================================
 * Layer-Level Verification
 *============================================================================*/

/**
 * @brief Verify a single layer's certificate
 */
bool cv_verify_layer_cert(const cv_layer_cert_t *layer,
                          uint32_t expected_layer_idx,
                          int32_t max_allowed_error_lsb)
{
    if (!layer) {
        return false;
    }

    /* Check layer index matches expected */
    if (layer->layer_idx != expected_layer_idx) {
        return false;
    }

    /* Check error bound */
    if (layer->max_error_lsb > max_allowed_error_lsb) {
        return false;
    }

    /* Mean error should be <= max error */
    if (layer->mean_error_lsb > layer->max_error_lsb) {
        return false;
    }

    return true;
}

/*============================================================================
 * Error Analysis Helpers
 *============================================================================*/

/**
 * @brief Convert LSB error to floating-point equivalent
 *
 * In Q16.16 format, 1 LSB = 1/65536 = 0.0000152587890625
 */
int32_t cv_lsb_to_q16(int32_t lsb_count)
{
    /* Returns the Q16.16 representation of the error magnitude */
    return lsb_count;  /* In Q16.16, error in LSBs IS the Q16.16 value */
}

/**
 * @brief Check if error is within typical quantization tolerance
 *
 * Typical tolerance: 1 LSB (rounding error only)
 * Relaxed tolerance: 2-4 LSB (for numerical edge cases)
 */
bool cv_error_within_typical(int32_t error_lsb)
{
    return error_lsb <= 1;
}

bool cv_error_within_relaxed(int32_t error_lsb)
{
    return error_lsb <= 4;
}
