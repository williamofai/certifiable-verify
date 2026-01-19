/**
 * @file test_inference.c
 * @brief Unit tests for inference result verification
 * @traceability CV-MATH-001 S7
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* Structures (must match inference.c) */
typedef struct {
    uint32_t sample_idx;
    uint32_t class_count;
    const int32_t *logits_q16;
    uint32_t predicted_class;
    int32_t confidence_q16;
} cv_prediction_t;

typedef struct {
    uint8_t bundle_root[32];
    uint32_t prediction_count;
    const cv_prediction_t *predictions;
    uint8_t predictions_hash[32];
} cv_inference_result_t;

typedef struct {
    uint32_t layer_idx;
    int32_t min_activation_q16;
    int32_t max_activation_q16;
    int32_t mean_activation_q16;
} cv_activation_stats_t;

/* External declarations */
extern cv_result_t cv_hash_prediction(const cv_prediction_t *pred,
                                       uint8_t hash_out[32],
                                       cv_fault_flags_t *faults);

extern cv_result_t cv_compute_predictions_hash(const cv_prediction_t *predictions,
                                                uint32_t prediction_count,
                                                uint8_t hash_out[32],
                                                cv_fault_flags_t *faults);

extern cv_result_t cv_verify_inference_hash(const cv_inference_result_t *result,
                                             cv_stage_result_t *stage_result,
                                             cv_fault_flags_t *faults);

extern bool cv_verify_prediction_argmax(const cv_prediction_t *pred);
extern bool cv_verify_all_predictions_argmax(const cv_prediction_t *predictions,
                                              uint32_t prediction_count);

extern bool cv_verify_activation_bounds(int32_t activation_q16,
                                         int32_t min_q16, int32_t max_q16);
extern bool cv_verify_layer_bounds(const cv_activation_stats_t *stats,
                                    int32_t envelope_min_q16,
                                    int32_t envelope_max_q16);

extern bool cv_verify_inference_bundle_binding(const cv_inference_result_t *result,
                                                const uint8_t expected_bundle_root[32]);

extern bool cv_confidence_exceeds_threshold(int32_t confidence_q16, int32_t threshold_q16);
extern uint32_t cv_count_confident_predictions(const cv_prediction_t *predictions,
                                                uint32_t prediction_count,
                                                int32_t threshold_q16);
extern int32_t cv_mean_confidence(const cv_prediction_t *predictions,
                                   uint32_t prediction_count);

extern void cv_compute_class_distribution(const cv_prediction_t *predictions,
                                           uint32_t prediction_count,
                                           uint32_t *class_counts,
                                           uint32_t max_classes);
extern uint32_t cv_most_common_class(const cv_prediction_t *predictions,
                                      uint32_t prediction_count,
                                      uint32_t num_classes);

static int tests_run = 0;
static int tests_passed = 0;

#define RUN_TEST(test) do { \
    printf("  %s... ", #test); \
    tests_run++; \
    if (test()) { \
        printf("PASS\n"); \
        tests_passed++; \
    } else { \
        printf("FAIL\n"); \
    } \
} while(0)

#define ASSERT(cond) do { \
    if (!(cond)) { \
        printf("ASSERT FAILED: %s (line %d)\n", #cond, __LINE__); \
        return 0; \
    } \
} while(0)

/*============================================================================
 * Test Data
 *============================================================================*/

static int32_t test_logits_3class[3] = {0x10000, 0x30000, 0x20000};  /* 1.0, 3.0, 2.0 */
static int32_t test_logits_equal[3] = {0x10000, 0x10000, 0x10000};

/*============================================================================
 * Prediction Hash Tests
 *============================================================================*/

static int test_prediction_hash_basic(void)
{
    cv_prediction_t pred = {0};
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    pred.sample_idx = 0;
    pred.class_count = 3;
    pred.logits_q16 = test_logits_3class;
    pred.predicted_class = 1;
    pred.confidence_q16 = 0x30000;

    cv_result_t rc = cv_hash_prediction(&pred, hash, &faults);
    ASSERT(rc == CV_OK);

    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(hash, zero));

    return 1;
}

static int test_prediction_hash_determinism(void)
{
    cv_prediction_t pred = {0};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};

    pred.sample_idx = 5;
    pred.class_count = 3;
    pred.logits_q16 = test_logits_3class;
    pred.predicted_class = 1;
    pred.confidence_q16 = 0x28000;

    cv_hash_prediction(&pred, hash1, &faults);
    cv_hash_prediction(&pred, hash2, &faults);

    ASSERT(cv_hash_equal(hash1, hash2));

    return 1;
}

static int test_predictions_hash_basic(void)
{
    cv_prediction_t preds[2];
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    preds[0].sample_idx = 0;
    preds[0].class_count = 3;
    preds[0].logits_q16 = test_logits_3class;
    preds[0].predicted_class = 1;
    preds[0].confidence_q16 = 0x30000;

    preds[1].sample_idx = 1;
    preds[1].class_count = 3;
    preds[1].logits_q16 = test_logits_3class;
    preds[1].predicted_class = 1;
    preds[1].confidence_q16 = 0x28000;

    cv_result_t rc = cv_compute_predictions_hash(preds, 2, hash, &faults);
    ASSERT(rc == CV_OK);

    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(hash, zero));

    return 1;
}

static int test_predictions_hash_empty(void)
{
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_compute_predictions_hash(NULL, 0, hash, &faults);
    ASSERT(rc == CV_OK);

    return 1;
}

/*============================================================================
 * Inference Verification Tests
 *============================================================================*/

static int test_verify_inference_valid(void)
{
    cv_prediction_t preds[2];
    cv_inference_result_t result = {0};
    cv_stage_result_t stage_result;
    cv_fault_flags_t faults = {0};

    preds[0].sample_idx = 0;
    preds[0].class_count = 3;
    preds[0].logits_q16 = test_logits_3class;
    preds[0].predicted_class = 1;
    preds[0].confidence_q16 = 0x30000;

    preds[1].sample_idx = 1;
    preds[1].class_count = 3;
    preds[1].logits_q16 = test_logits_3class;
    preds[1].predicted_class = 1;
    preds[1].confidence_q16 = 0x28000;

    memset(result.bundle_root, 0xAA, 32);
    result.prediction_count = 2;
    result.predictions = preds;

    /* Compute correct hash */
    cv_compute_predictions_hash(preds, 2, result.predictions_hash, &faults);

    cv_result_t rc = cv_verify_inference_hash(&result, &stage_result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(stage_result.valid == true);

    return 1;
}

static int test_verify_inference_invalid_hash(void)
{
    cv_prediction_t preds[1];
    cv_inference_result_t result = {0};
    cv_stage_result_t stage_result;
    cv_fault_flags_t faults = {0};

    preds[0].sample_idx = 0;
    preds[0].class_count = 3;
    preds[0].logits_q16 = test_logits_3class;
    preds[0].predicted_class = 1;
    preds[0].confidence_q16 = 0x30000;

    result.prediction_count = 1;
    result.predictions = preds;
    memset(result.predictions_hash, 0xFF, 32);  /* Wrong hash */

    cv_result_t rc = cv_verify_inference_hash(&result, &stage_result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(stage_result.valid == false);

    return 1;
}

/*============================================================================
 * Argmax Verification Tests
 *============================================================================*/

static int test_argmax_correct(void)
{
    cv_prediction_t pred = {0};

    pred.class_count = 3;
    pred.logits_q16 = test_logits_3class;  /* max at index 1 */
    pred.predicted_class = 1;

    ASSERT(cv_verify_prediction_argmax(&pred) == true);

    return 1;
}

static int test_argmax_incorrect(void)
{
    cv_prediction_t pred = {0};

    pred.class_count = 3;
    pred.logits_q16 = test_logits_3class;  /* max at index 1 */
    pred.predicted_class = 0;  /* Wrong! */

    ASSERT(cv_verify_prediction_argmax(&pred) == false);

    return 1;
}

static int test_argmax_first_max(void)
{
    cv_prediction_t pred = {0};

    pred.class_count = 3;
    pred.logits_q16 = test_logits_equal;  /* All equal - first wins */
    pred.predicted_class = 0;

    ASSERT(cv_verify_prediction_argmax(&pred) == true);

    return 1;
}

static int test_all_predictions_argmax_valid(void)
{
    cv_prediction_t preds[2];

    preds[0].class_count = 3;
    preds[0].logits_q16 = test_logits_3class;
    preds[0].predicted_class = 1;

    preds[1].class_count = 3;
    preds[1].logits_q16 = test_logits_3class;
    preds[1].predicted_class = 1;

    ASSERT(cv_verify_all_predictions_argmax(preds, 2) == true);

    return 1;
}

static int test_all_predictions_argmax_one_invalid(void)
{
    cv_prediction_t preds[2];

    preds[0].class_count = 3;
    preds[0].logits_q16 = test_logits_3class;
    preds[0].predicted_class = 1;

    preds[1].class_count = 3;
    preds[1].logits_q16 = test_logits_3class;
    preds[1].predicted_class = 2;  /* Wrong! */

    ASSERT(cv_verify_all_predictions_argmax(preds, 2) == false);

    return 1;
}

/*============================================================================
 * Activation Bounds Tests
 *============================================================================*/

static int test_activation_within_bounds(void)
{
    ASSERT(cv_verify_activation_bounds(0x10000, 0, 0x20000) == true);
    ASSERT(cv_verify_activation_bounds(0, 0, 0x10000) == true);
    ASSERT(cv_verify_activation_bounds(0x20000, 0x20000, 0x20000) == true);

    return 1;
}

static int test_activation_outside_bounds(void)
{
    ASSERT(cv_verify_activation_bounds(-1, 0, 0x10000) == false);
    ASSERT(cv_verify_activation_bounds(0x20001, 0, 0x20000) == false);

    return 1;
}

static int test_layer_bounds_valid(void)
{
    cv_activation_stats_t stats = {0};

    stats.layer_idx = 0;
    stats.min_activation_q16 = 0x8000;
    stats.max_activation_q16 = 0x18000;
    stats.mean_activation_q16 = 0x10000;

    ASSERT(cv_verify_layer_bounds(&stats, 0, 0x20000) == true);

    return 1;
}

static int test_layer_bounds_min_violated(void)
{
    cv_activation_stats_t stats = {0};

    stats.min_activation_q16 = -0x1000;
    stats.max_activation_q16 = 0x10000;
    stats.mean_activation_q16 = 0x8000;

    ASSERT(cv_verify_layer_bounds(&stats, 0, 0x20000) == false);

    return 1;
}

/*============================================================================
 * Bundle Binding Tests
 *============================================================================*/

static int test_bundle_binding_valid(void)
{
    cv_inference_result_t result = {0};
    uint8_t expected[32];

    memset(result.bundle_root, 0xBB, 32);
    memset(expected, 0xBB, 32);

    ASSERT(cv_verify_inference_bundle_binding(&result, expected) == true);

    return 1;
}

static int test_bundle_binding_invalid(void)
{
    cv_inference_result_t result = {0};
    uint8_t expected[32];

    memset(result.bundle_root, 0xBB, 32);
    memset(expected, 0xCC, 32);

    ASSERT(cv_verify_inference_bundle_binding(&result, expected) == false);

    return 1;
}

/*============================================================================
 * Confidence Tests
 *============================================================================*/

static int test_confidence_threshold(void)
{
    ASSERT(cv_confidence_exceeds_threshold(0x10000, 0x8000) == true);
    ASSERT(cv_confidence_exceeds_threshold(0x8000, 0x8000) == true);
    ASSERT(cv_confidence_exceeds_threshold(0x7FFF, 0x8000) == false);

    return 1;
}

static int test_count_confident_predictions(void)
{
    cv_prediction_t preds[3];

    preds[0].confidence_q16 = 0x10000;  /* Above threshold */
    preds[1].confidence_q16 = 0x4000;   /* Below threshold */
    preds[2].confidence_q16 = 0x18000;  /* Above threshold */

    ASSERT(cv_count_confident_predictions(preds, 3, 0x8000) == 2);

    return 1;
}

static int test_mean_confidence(void)
{
    cv_prediction_t preds[3];

    preds[0].confidence_q16 = 0x10000;  /* 1.0 */
    preds[1].confidence_q16 = 0x20000;  /* 2.0 */
    preds[2].confidence_q16 = 0x30000;  /* 3.0 */

    /* Mean = 2.0 = 0x20000 */
    ASSERT(cv_mean_confidence(preds, 3) == 0x20000);

    return 1;
}

/*============================================================================
 * Class Distribution Tests
 *============================================================================*/

static int test_class_distribution(void)
{
    cv_prediction_t preds[5];
    uint32_t counts[4] = {0};

    preds[0].predicted_class = 0;
    preds[1].predicted_class = 1;
    preds[2].predicted_class = 1;
    preds[3].predicted_class = 2;
    preds[4].predicted_class = 1;

    cv_compute_class_distribution(preds, 5, counts, 4);

    ASSERT(counts[0] == 1);
    ASSERT(counts[1] == 3);
    ASSERT(counts[2] == 1);
    ASSERT(counts[3] == 0);

    return 1;
}

static int test_most_common_class(void)
{
    cv_prediction_t preds[5];

    preds[0].predicted_class = 0;
    preds[1].predicted_class = 2;
    preds[2].predicted_class = 2;
    preds[3].predicted_class = 1;
    preds[4].predicted_class = 2;

    ASSERT(cv_most_common_class(preds, 5, 4) == 2);

    return 1;
}

/*============================================================================
 * Error Handling Tests
 *============================================================================*/

static int test_prediction_hash_null(void)
{
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_hash_prediction(NULL, hash, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

static int test_verify_inference_null(void)
{
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_verify_inference_hash(NULL, &result, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_inference ===\n\n");

    printf("Prediction Hash:\n");
    RUN_TEST(test_prediction_hash_basic);
    RUN_TEST(test_prediction_hash_determinism);
    RUN_TEST(test_predictions_hash_basic);
    RUN_TEST(test_predictions_hash_empty);

    printf("\nInference Verification:\n");
    RUN_TEST(test_verify_inference_valid);
    RUN_TEST(test_verify_inference_invalid_hash);

    printf("\nArgmax Verification:\n");
    RUN_TEST(test_argmax_correct);
    RUN_TEST(test_argmax_incorrect);
    RUN_TEST(test_argmax_first_max);
    RUN_TEST(test_all_predictions_argmax_valid);
    RUN_TEST(test_all_predictions_argmax_one_invalid);

    printf("\nActivation Bounds:\n");
    RUN_TEST(test_activation_within_bounds);
    RUN_TEST(test_activation_outside_bounds);
    RUN_TEST(test_layer_bounds_valid);
    RUN_TEST(test_layer_bounds_min_violated);

    printf("\nBundle Binding:\n");
    RUN_TEST(test_bundle_binding_valid);
    RUN_TEST(test_bundle_binding_invalid);

    printf("\nConfidence:\n");
    RUN_TEST(test_confidence_threshold);
    RUN_TEST(test_count_confident_predictions);
    RUN_TEST(test_mean_confidence);

    printf("\nClass Distribution:\n");
    RUN_TEST(test_class_distribution);
    RUN_TEST(test_most_common_class);

    printf("\nError Handling:\n");
    RUN_TEST(test_prediction_hash_null);
    RUN_TEST(test_verify_inference_null);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
