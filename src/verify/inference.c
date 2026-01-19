/**
 * @file inference.c
 * @brief Inference result verification implementation
 * @traceability CV-MATH-001 S7
 *
 * Verifies that inference predictions are consistent with the deployed bundle
 * and that activations remain within operational bounds.
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include "cv_serialize.h"
#include <string.h>

/*============================================================================
 * Prediction Structure
 * @traceability CV-MATH-001 S7.2
 *============================================================================*/

typedef struct {
    uint32_t sample_idx;
    uint32_t class_count;
    const int32_t *logits_q16;          /**< Q16.16 logits */
    uint32_t predicted_class;
    int32_t confidence_q16;             /**< Q16.16 confidence */
} cv_prediction_t;

/*============================================================================
 * Inference Result Structure
 * @traceability CV-MATH-001 S7.2
 *============================================================================*/

typedef struct {
    uint8_t bundle_root[32];            /**< Binding to bundle attestation root */
    uint32_t prediction_count;
    const cv_prediction_t *predictions;
    uint8_t predictions_hash[32];       /**< H(all predictions) */
} cv_inference_result_t;

/*============================================================================
 * Activation Bounds Structure
 *============================================================================*/

typedef struct {
    uint32_t layer_idx;
    int32_t min_activation_q16;
    int32_t max_activation_q16;
    int32_t mean_activation_q16;
} cv_activation_stats_t;

/*============================================================================
 * Prediction Hash
 * @traceability CV-MATH-001 S7.3
 *
 * H_pred = H("CI:PREDICTIONS:v1" || sample_count || pred[0] || ... || pred[n-1])
 *============================================================================*/

cv_result_t cv_hash_prediction(const cv_prediction_t *pred,
                                uint8_t hash_out[32],
                                cv_fault_flags_t *faults)
{
    uint8_t preimage[1024];
    cv_buffer_t buf;
    uint32_t i;

    if (!pred || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_u32(&buf, pred->sample_idx);
    cv_buffer_append_u32(&buf, pred->class_count);

    /* Append logits */
    if (pred->logits_q16 && pred->class_count > 0) {
        for (i = 0; i < pred->class_count; i++) {
            cv_buffer_append_i32(&buf, pred->logits_q16[i]);
        }
    }

    cv_buffer_append_u32(&buf, pred->predicted_class);
    cv_buffer_append_i32(&buf, pred->confidence_q16);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

cv_result_t cv_compute_predictions_hash(const cv_prediction_t *predictions,
                                         uint32_t prediction_count,
                                         uint8_t hash_out[32],
                                         cv_fault_flags_t *faults)
{
    uint8_t preimage[8192];
    cv_buffer_t buf;
    uint32_t i, j;

    if (!hash_out || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_PREDICTIONS);
    cv_buffer_append_u32(&buf, prediction_count);

    if (predictions && prediction_count > 0) {
        for (i = 0; i < prediction_count; i++) {
            const cv_prediction_t *pred = &predictions[i];

            cv_buffer_append_u32(&buf, pred->sample_idx);
            cv_buffer_append_u32(&buf, pred->class_count);

            if (pred->logits_q16 && pred->class_count > 0) {
                for (j = 0; j < pred->class_count; j++) {
                    cv_buffer_append_i32(&buf, pred->logits_q16[j]);
                }
            }

            cv_buffer_append_u32(&buf, pred->predicted_class);
            cv_buffer_append_i32(&buf, pred->confidence_q16);
        }
    }

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

/*============================================================================
 * Inference Result Verification (Hash-Only Mode)
 * @traceability CV-MATH-001 S7.4, S7.5
 *============================================================================*/

cv_result_t cv_verify_inference_hash(const cv_inference_result_t *result,
                                      cv_stage_result_t *stage_result,
                                      cv_fault_flags_t *faults)
{
    uint8_t H_computed[32];
    cv_result_t rc;

    if (!result || !stage_result || !faults) {
        return CV_ERR_NULL;
    }

    /* Initialize result */
    stage_result->stage = CV_STAGE_INFERENCE;
    stage_result->valid = false;
    stage_result->evidence.hash.type = CV_EVIDENCE_HASH;
    cv_hash_copy(stage_result->evidence.hash.expected, result->predictions_hash);
    cv_hash_zero(stage_result->evidence.hash.computed);
    stage_result->evidence.hash.match = false;

    /* Compute predictions hash */
    rc = cv_compute_predictions_hash(result->predictions, result->prediction_count,
                                      H_computed, faults);
    if (rc != CV_OK) {
        return rc;
    }

    cv_hash_copy(stage_result->evidence.hash.computed, H_computed);
    stage_result->evidence.hash.match = cv_hash_equal(H_computed, result->predictions_hash);
    stage_result->valid = stage_result->evidence.hash.match;

    return CV_OK;
}

/*============================================================================
 * Prediction Validation
 *============================================================================*/

/**
 * @brief Verify predicted class matches argmax of logits
 */
bool cv_verify_prediction_argmax(const cv_prediction_t *pred)
{
    uint32_t i;
    uint32_t max_idx = 0;
    int32_t max_val;

    if (!pred || !pred->logits_q16 || pred->class_count == 0) {
        return false;
    }

    max_val = pred->logits_q16[0];
    for (i = 1; i < pred->class_count; i++) {
        if (pred->logits_q16[i] > max_val) {
            max_val = pred->logits_q16[i];
            max_idx = i;
        }
    }

    return pred->predicted_class == max_idx;
}

/**
 * @brief Verify all predictions have consistent argmax
 */
bool cv_verify_all_predictions_argmax(const cv_prediction_t *predictions,
                                       uint32_t prediction_count)
{
    uint32_t i;

    if (!predictions) {
        return prediction_count == 0;
    }

    for (i = 0; i < prediction_count; i++) {
        if (!cv_verify_prediction_argmax(&predictions[i])) {
            return false;
        }
    }

    return true;
}

/*============================================================================
 * Activation Bounds Verification
 * @traceability CV-MATH-001 S7.6
 *============================================================================*/

/**
 * @brief Verify activation is within bounds
 */
bool cv_verify_activation_bounds(int32_t activation_q16,
                                  int32_t min_q16,
                                  int32_t max_q16)
{
    return activation_q16 >= min_q16 && activation_q16 <= max_q16;
}

/**
 * @brief Verify layer activation stats are within operational envelope
 */
bool cv_verify_layer_bounds(const cv_activation_stats_t *stats,
                            int32_t envelope_min_q16,
                            int32_t envelope_max_q16)
{
    if (!stats) {
        return false;
    }

    /* Min and max must be within envelope */
    if (stats->min_activation_q16 < envelope_min_q16) {
        return false;
    }
    if (stats->max_activation_q16 > envelope_max_q16) {
        return false;
    }

    /* Mean should be between min and max */
    if (stats->mean_activation_q16 < stats->min_activation_q16 ||
        stats->mean_activation_q16 > stats->max_activation_q16) {
        return false;
    }

    return true;
}

/*============================================================================
 * Binding Verification
 *============================================================================*/

/**
 * @brief Verify bundle binding
 */
bool cv_verify_inference_bundle_binding(const cv_inference_result_t *result,
                                         const uint8_t expected_bundle_root[32])
{
    if (!result || !expected_bundle_root) {
        return false;
    }
    return cv_hash_equal(result->bundle_root, expected_bundle_root);
}

/*============================================================================
 * Confidence Analysis
 *============================================================================*/

/**
 * @brief Check if confidence exceeds threshold
 */
bool cv_confidence_exceeds_threshold(int32_t confidence_q16, int32_t threshold_q16)
{
    return confidence_q16 >= threshold_q16;
}

/**
 * @brief Count predictions meeting confidence threshold
 */
uint32_t cv_count_confident_predictions(const cv_prediction_t *predictions,
                                         uint32_t prediction_count,
                                         int32_t threshold_q16)
{
    uint32_t count = 0;
    uint32_t i;

    if (!predictions) {
        return 0;
    }

    for (i = 0; i < prediction_count; i++) {
        if (predictions[i].confidence_q16 >= threshold_q16) {
            count++;
        }
    }

    return count;
}

/**
 * @brief Compute mean confidence
 */
int32_t cv_mean_confidence(const cv_prediction_t *predictions,
                           uint32_t prediction_count)
{
    int64_t sum = 0;
    uint32_t i;

    if (!predictions || prediction_count == 0) {
        return 0;
    }

    for (i = 0; i < prediction_count; i++) {
        sum += predictions[i].confidence_q16;
    }

    return (int32_t)(sum / (int64_t)prediction_count);
}

/*============================================================================
 * Class Distribution Analysis
 *============================================================================*/

/**
 * @brief Count predictions per class
 *
 * @param predictions Array of predictions
 * @param prediction_count Number of predictions
 * @param class_counts Output array (must be at least max_class+1 elements)
 * @param max_classes Size of class_counts array
 */
void cv_compute_class_distribution(const cv_prediction_t *predictions,
                                    uint32_t prediction_count,
                                    uint32_t *class_counts,
                                    uint32_t max_classes)
{
    uint32_t i;

    if (!predictions || !class_counts) {
        return;
    }

    /* Zero counts */
    for (i = 0; i < max_classes; i++) {
        class_counts[i] = 0;
    }

    /* Count each class */
    for (i = 0; i < prediction_count; i++) {
        uint32_t cls = predictions[i].predicted_class;
        if (cls < max_classes) {
            class_counts[cls]++;
        }
    }
}

/**
 * @brief Find most common predicted class
 */
uint32_t cv_most_common_class(const cv_prediction_t *predictions,
                               uint32_t prediction_count,
                               uint32_t num_classes)
{
    uint32_t counts[256] = {0};  /* Static buffer for up to 256 classes */
    uint32_t max_count = 0;
    uint32_t max_class = 0;
    uint32_t i;

    if (!predictions || prediction_count == 0 || num_classes == 0) {
        return 0;
    }

    if (num_classes > 256) {
        num_classes = 256;
    }

    cv_compute_class_distribution(predictions, prediction_count, counts, num_classes);

    for (i = 0; i < num_classes; i++) {
        if (counts[i] > max_count) {
            max_count = counts[i];
            max_class = i;
        }
    }

    return max_class;
}
