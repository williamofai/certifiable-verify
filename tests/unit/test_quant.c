/**
 * @file test_quant.c
 * @brief Unit tests for quantization certificate verification
 * @traceability CV-MATH-001 S5
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* Layer certificate structure (must match quant.c) */
typedef struct {
    uint32_t layer_idx;
    uint32_t weight_count;
    int32_t max_error_lsb;
    int32_t mean_error_lsb;
    uint8_t layer_hash[32];
} cv_layer_cert_t;

/* Quantization certificate structure */
typedef struct {
    uint8_t input_hash[32];
    uint8_t output_hash[32];
    uint32_t layer_count;
    const cv_layer_cert_t *layers;
    int32_t max_error_lsb;
    uint8_t certificate_hash[32];
} cv_quant_cert_t;

/* Detailed evidence structure */
typedef struct {
    bool hash_valid;
    bool bounds_valid;
    uint32_t first_layer_violation;
    int32_t max_observed_error;
    uint32_t total_weights;
} cv_quant_evidence_t;

/* External declarations */
extern cv_result_t cv_hash_layer_cert(const cv_layer_cert_t *layer,
                                       uint8_t hash_out[32],
                                       cv_fault_flags_t *faults);

extern cv_result_t cv_compute_certificate_hash(const cv_quant_cert_t *cert,
                                                uint8_t hash_out[32],
                                                cv_fault_flags_t *faults);

extern bool cv_verify_error_bounds(const cv_quant_cert_t *cert,
                                   int32_t max_allowed_error_lsb);

extern cv_result_t cv_verify_quant_hash(const cv_quant_cert_t *cert,
                                         int32_t max_allowed_error_lsb,
                                         cv_stage_result_t *result,
                                         cv_fault_flags_t *faults);

extern cv_result_t cv_verify_quant_detailed(const cv_quant_cert_t *cert,
                                             int32_t max_allowed_error_lsb,
                                             cv_quant_evidence_t *evidence,
                                             cv_fault_flags_t *faults);

extern bool cv_verify_quant_input_binding(const cv_quant_cert_t *cert,
                                           const uint8_t expected_input_hash[32]);

extern bool cv_verify_quant_output_binding(const cv_quant_cert_t *cert,
                                            const uint8_t expected_output_hash[32]);

extern bool cv_verify_layer_cert(const cv_layer_cert_t *layer,
                                  uint32_t expected_layer_idx,
                                  int32_t max_allowed_error_lsb);

extern bool cv_error_within_typical(int32_t error_lsb);
extern bool cv_error_within_relaxed(int32_t error_lsb);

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
 * Helper: Create valid certificate
 *============================================================================*/

static cv_layer_cert_t test_layers[3];

static void create_valid_cert(cv_quant_cert_t *cert, cv_fault_flags_t *faults)
{
    int i;

    memset(cert->input_hash, 0x11, 32);
    memset(cert->output_hash, 0x22, 32);
    cert->layer_count = 3;
    cert->layers = test_layers;
    cert->max_error_lsb = 2;

    for (i = 0; i < 3; i++) {
        test_layers[i].layer_idx = (uint32_t)i;
        test_layers[i].weight_count = 1000 * (uint32_t)(i + 1);
        test_layers[i].max_error_lsb = i + 1;  /* 1, 2, 3 - but max is 2 */
        test_layers[i].mean_error_lsb = i;
        memset(test_layers[i].layer_hash, (uint8_t)(0x30 + i), 32);
    }
    test_layers[2].max_error_lsb = 2;  /* Keep within bounds */

    /* Compute actual certificate hash */
    cv_compute_certificate_hash(cert, cert->certificate_hash, faults);
}

/*============================================================================
 * Certificate Hash Tests
 *============================================================================*/

static int test_cert_hash_basic(void)
{
    cv_quant_cert_t cert = {0};
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    memset(cert.input_hash, 0xAA, 32);
    memset(cert.output_hash, 0xBB, 32);
    cert.layer_count = 0;
    cert.layers = NULL;
    cert.max_error_lsb = 1;

    cv_result_t rc = cv_compute_certificate_hash(&cert, hash, &faults);
    ASSERT(rc == CV_OK);

    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(hash, zero));

    return 1;
}

static int test_cert_hash_determinism(void)
{
    cv_quant_cert_t cert = {0};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};

    memset(cert.input_hash, 0xCC, 32);
    memset(cert.output_hash, 0xDD, 32);
    cert.layer_count = 0;
    cert.layers = NULL;
    cert.max_error_lsb = 5;

    cv_compute_certificate_hash(&cert, hash1, &faults);
    cv_compute_certificate_hash(&cert, hash2, &faults);

    ASSERT(cv_hash_equal(hash1, hash2));

    return 1;
}

static int test_cert_hash_with_layers(void)
{
    cv_quant_cert_t cert = {0};
    cv_layer_cert_t layers[2];
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    memset(cert.input_hash, 0x11, 32);
    memset(cert.output_hash, 0x22, 32);
    cert.layer_count = 2;
    cert.layers = layers;
    cert.max_error_lsb = 3;

    layers[0].layer_idx = 0;
    layers[0].weight_count = 100;
    layers[0].max_error_lsb = 2;
    layers[0].mean_error_lsb = 1;
    memset(layers[0].layer_hash, 0x33, 32);

    layers[1].layer_idx = 1;
    layers[1].weight_count = 200;
    layers[1].max_error_lsb = 3;
    layers[1].mean_error_lsb = 2;
    memset(layers[1].layer_hash, 0x44, 32);

    cv_result_t rc = cv_compute_certificate_hash(&cert, hash, &faults);
    ASSERT(rc == CV_OK);

    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(hash, zero));

    return 1;
}

static int test_cert_hash_input_sensitive(void)
{
    cv_quant_cert_t cert1 = {0}, cert2 = {0};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};

    memset(cert1.input_hash, 0xAA, 32);
    memset(cert2.input_hash, 0xBB, 32);  /* Different input */
    memset(cert1.output_hash, 0xCC, 32);
    memset(cert2.output_hash, 0xCC, 32);
    cert1.layer_count = cert2.layer_count = 0;
    cert1.max_error_lsb = cert2.max_error_lsb = 1;

    cv_compute_certificate_hash(&cert1, hash1, &faults);
    cv_compute_certificate_hash(&cert2, hash2, &faults);

    ASSERT(!cv_hash_equal(hash1, hash2));

    return 1;
}

/*============================================================================
 * Error Bound Tests
 *============================================================================*/

static int test_error_bounds_valid(void)
{
    cv_quant_cert_t cert = {0};
    cv_fault_flags_t faults = {0};

    create_valid_cert(&cert, &faults);

    ASSERT(cv_verify_error_bounds(&cert, 2) == true);
    ASSERT(cv_verify_error_bounds(&cert, 3) == true);
    ASSERT(cv_verify_error_bounds(&cert, 10) == true);

    return 1;
}

static int test_error_bounds_global_exceeded(void)
{
    cv_quant_cert_t cert = {0};
    cv_fault_flags_t faults = {0};

    create_valid_cert(&cert, &faults);
    cert.max_error_lsb = 5;  /* Exceeds limit */

    ASSERT(cv_verify_error_bounds(&cert, 4) == false);
    ASSERT(cv_verify_error_bounds(&cert, 5) == true);

    return 1;
}

static int test_error_bounds_layer_exceeded(void)
{
    cv_quant_cert_t cert = {0};
    cv_fault_flags_t faults = {0};

    create_valid_cert(&cert, &faults);
    test_layers[1].max_error_lsb = 10;  /* Layer 1 exceeds */

    ASSERT(cv_verify_error_bounds(&cert, 5) == false);
    ASSERT(cv_verify_error_bounds(&cert, 10) == true);

    return 1;
}

/*============================================================================
 * Full Verification Tests
 *============================================================================*/

static int test_verify_valid_cert(void)
{
    cv_quant_cert_t cert = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};

    create_valid_cert(&cert, &faults);

    cv_result_t rc = cv_verify_quant_hash(&cert, 5, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == true);
    ASSERT(result.evidence.hash.match == true);

    return 1;
}

static int test_verify_invalid_hash(void)
{
    cv_quant_cert_t cert = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};

    create_valid_cert(&cert, &faults);
    memset(cert.certificate_hash, 0xFF, 32);  /* Wrong hash */

    cv_result_t rc = cv_verify_quant_hash(&cert, 5, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == false);

    return 1;
}

static int test_verify_bounds_exceeded(void)
{
    cv_quant_cert_t cert = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};

    create_valid_cert(&cert, &faults);

    /* Hash is valid but bounds exceeded */
    cv_result_t rc = cv_verify_quant_hash(&cert, 1, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == false);  /* max_error is 2, limit is 1 */

    return 1;
}

/*============================================================================
 * Detailed Evidence Tests
 *============================================================================*/

static int test_detailed_evidence_valid(void)
{
    cv_quant_cert_t cert = {0};
    cv_quant_evidence_t evidence;
    cv_fault_flags_t faults = {0};

    create_valid_cert(&cert, &faults);

    cv_result_t rc = cv_verify_quant_detailed(&cert, 5, &evidence, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(evidence.hash_valid == true);
    ASSERT(evidence.bounds_valid == true);
    ASSERT(evidence.total_weights == 6000);  /* 1000 + 2000 + 3000 */

    return 1;
}

static int test_detailed_evidence_violation(void)
{
    cv_quant_cert_t cert = {0};
    cv_quant_evidence_t evidence;
    cv_fault_flags_t faults = {0};

    create_valid_cert(&cert, &faults);
    test_layers[1].max_error_lsb = 10;  /* Violation in layer 1 */

    cv_result_t rc = cv_verify_quant_detailed(&cert, 5, &evidence, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(evidence.bounds_valid == false);
    ASSERT(evidence.first_layer_violation == 1);
    ASSERT(evidence.max_observed_error == 10);

    return 1;
}

/*============================================================================
 * Binding Tests
 *============================================================================*/

static int test_input_binding_valid(void)
{
    cv_quant_cert_t cert = {0};
    uint8_t expected[32];

    memset(cert.input_hash, 0xAA, 32);
    memset(expected, 0xAA, 32);

    ASSERT(cv_verify_quant_input_binding(&cert, expected) == true);

    return 1;
}

static int test_input_binding_invalid(void)
{
    cv_quant_cert_t cert = {0};
    uint8_t expected[32];

    memset(cert.input_hash, 0xAA, 32);
    memset(expected, 0xBB, 32);

    ASSERT(cv_verify_quant_input_binding(&cert, expected) == false);

    return 1;
}

static int test_output_binding_valid(void)
{
    cv_quant_cert_t cert = {0};
    uint8_t expected[32];

    memset(cert.output_hash, 0xCC, 32);
    memset(expected, 0xCC, 32);

    ASSERT(cv_verify_quant_output_binding(&cert, expected) == true);

    return 1;
}

/*============================================================================
 * Layer Verification Tests
 *============================================================================*/

static int test_layer_cert_valid(void)
{
    cv_layer_cert_t layer = {0};

    layer.layer_idx = 5;
    layer.weight_count = 1000;
    layer.max_error_lsb = 2;
    layer.mean_error_lsb = 1;

    ASSERT(cv_verify_layer_cert(&layer, 5, 3) == true);

    return 1;
}

static int test_layer_cert_wrong_index(void)
{
    cv_layer_cert_t layer = {0};

    layer.layer_idx = 5;

    ASSERT(cv_verify_layer_cert(&layer, 6, 10) == false);

    return 1;
}

static int test_layer_cert_bounds_exceeded(void)
{
    cv_layer_cert_t layer = {0};

    layer.layer_idx = 0;
    layer.max_error_lsb = 5;
    layer.mean_error_lsb = 2;

    ASSERT(cv_verify_layer_cert(&layer, 0, 4) == false);
    ASSERT(cv_verify_layer_cert(&layer, 0, 5) == true);

    return 1;
}

/*============================================================================
 * Error Helper Tests
 *============================================================================*/

static int test_error_within_typical(void)
{
    ASSERT(cv_error_within_typical(0) == true);
    ASSERT(cv_error_within_typical(1) == true);
    ASSERT(cv_error_within_typical(2) == false);

    return 1;
}

static int test_error_within_relaxed(void)
{
    ASSERT(cv_error_within_relaxed(0) == true);
    ASSERT(cv_error_within_relaxed(4) == true);
    ASSERT(cv_error_within_relaxed(5) == false);

    return 1;
}

/*============================================================================
 * Error Handling Tests
 *============================================================================*/

static int test_cert_hash_null(void)
{
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_compute_certificate_hash(NULL, hash, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

static int test_verify_null(void)
{
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_verify_quant_hash(NULL, 5, &result, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_quant ===\n\n");

    printf("Certificate Hash:\n");
    RUN_TEST(test_cert_hash_basic);
    RUN_TEST(test_cert_hash_determinism);
    RUN_TEST(test_cert_hash_with_layers);
    RUN_TEST(test_cert_hash_input_sensitive);

    printf("\nError Bounds:\n");
    RUN_TEST(test_error_bounds_valid);
    RUN_TEST(test_error_bounds_global_exceeded);
    RUN_TEST(test_error_bounds_layer_exceeded);

    printf("\nFull Verification:\n");
    RUN_TEST(test_verify_valid_cert);
    RUN_TEST(test_verify_invalid_hash);
    RUN_TEST(test_verify_bounds_exceeded);

    printf("\nDetailed Evidence:\n");
    RUN_TEST(test_detailed_evidence_valid);
    RUN_TEST(test_detailed_evidence_violation);

    printf("\nBindings:\n");
    RUN_TEST(test_input_binding_valid);
    RUN_TEST(test_input_binding_invalid);
    RUN_TEST(test_output_binding_valid);

    printf("\nLayer Verification:\n");
    RUN_TEST(test_layer_cert_valid);
    RUN_TEST(test_layer_cert_wrong_index);
    RUN_TEST(test_layer_cert_bounds_exceeded);

    printf("\nError Helpers:\n");
    RUN_TEST(test_error_within_typical);
    RUN_TEST(test_error_within_relaxed);

    printf("\nError Handling:\n");
    RUN_TEST(test_cert_hash_null);
    RUN_TEST(test_verify_null);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
