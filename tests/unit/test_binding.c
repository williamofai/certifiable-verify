/**
 * @file test_binding.c
 * @brief Unit tests for cross-artifact binding verification
 * @traceability CV-MATH-001 §9
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* Binding hashes structure (must match binding.c) */
typedef struct {
    uint8_t data_M_data[32];
    uint8_t training_data_root[32];
    uint8_t training_final_weights_hash[32];
    uint8_t quant_input_hash[32];
    uint8_t quant_certificate_hash[32];
    uint8_t bundle_quant_cert_hash[32];
    uint8_t bundle_attestation_root[32];
    uint8_t inference_bundle_root[32];
    uint8_t ledger_bundle_root[32];
    uint8_t ledger_policy_hash[32];
    uint8_t policy_hash[32];
} cv_binding_hashes_t;

/* External declarations */
extern cv_result_t cv_verify_all_bindings(const cv_binding_hashes_t *hashes,
                                           cv_binding_evidence_t bindings[CV_BINDING_COUNT],
                                           uint32_t *bindings_passed,
                                           cv_fault_flags_t *faults);

extern bool cv_binding_graph_connected(const cv_binding_evidence_t bindings[CV_BINDING_COUNT]);
extern uint32_t cv_find_broken_binding(const cv_binding_evidence_t bindings[CV_BINDING_COUNT]);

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
 * Helper: Create valid binding hashes
 *============================================================================*/

static void create_valid_hashes(cv_binding_hashes_t *h)
{
    memset(h->data_M_data, 0x11, 32);
    memset(h->training_data_root, 0x11, 32);

    memset(h->training_final_weights_hash, 0x22, 32);
    memset(h->quant_input_hash, 0x22, 32);

    memset(h->quant_certificate_hash, 0x33, 32);
    memset(h->bundle_quant_cert_hash, 0x33, 32);

    memset(h->bundle_attestation_root, 0x44, 32);
    memset(h->inference_bundle_root, 0x44, 32);
    memset(h->ledger_bundle_root, 0x44, 32);

    memset(h->policy_hash, 0x55, 32);
    memset(h->ledger_policy_hash, 0x55, 32);
}

/*============================================================================
 * Tests
 *============================================================================*/

static int test_all_bindings_valid(void)
{
    cv_binding_hashes_t hashes;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    create_valid_hashes(&hashes);

    cv_result_t rc = cv_verify_all_bindings(&hashes, bindings, &passed, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(passed == CV_BINDING_COUNT);

    for (int i = 0; i < CV_BINDING_COUNT; i++) {
        ASSERT(bindings[i].valid == true);
    }

    return 1;
}

static int test_graph_connected_all_valid(void)
{
    cv_binding_hashes_t hashes;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    create_valid_hashes(&hashes);
    cv_verify_all_bindings(&hashes, bindings, &passed, &faults);

    ASSERT(cv_binding_graph_connected(bindings) == true);

    return 1;
}

static int test_binding_1_broken(void)
{
    cv_binding_hashes_t hashes;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    create_valid_hashes(&hashes);
    memset(hashes.training_data_root, 0xFF, 32);

    cv_verify_all_bindings(&hashes, bindings, &passed, &faults);

    ASSERT(passed == CV_BINDING_COUNT - 1);
    ASSERT(bindings[0].valid == false);

    return 1;
}

static int test_binding_2_broken(void)
{
    cv_binding_hashes_t hashes;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    create_valid_hashes(&hashes);
    memset(hashes.quant_input_hash, 0xEE, 32);

    cv_verify_all_bindings(&hashes, bindings, &passed, &faults);

    ASSERT(bindings[1].valid == false);

    return 1;
}

static int test_all_bindings_broken(void)
{
    cv_binding_hashes_t hashes;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    memset(&hashes, 0, sizeof(hashes));
    int i;
    for (i = 0; i < 11; i++) {
        ((uint8_t*)&hashes)[i * 32] = (uint8_t)(i + 1);
    }

    cv_verify_all_bindings(&hashes, bindings, &passed, &faults);

    ASSERT(passed == 0);

    return 1;
}

static int test_find_broken_first(void)
{
    cv_binding_hashes_t hashes;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    create_valid_hashes(&hashes);
    memset(hashes.training_data_root, 0x88, 32);

    cv_verify_all_bindings(&hashes, bindings, &passed, &faults);

    ASSERT(cv_find_broken_binding(bindings) == 0);

    return 1;
}

static int test_find_broken_none(void)
{
    cv_binding_hashes_t hashes;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    create_valid_hashes(&hashes);
    cv_verify_all_bindings(&hashes, bindings, &passed, &faults);

    ASSERT(cv_find_broken_binding(bindings) == CV_BINDING_COUNT);

    return 1;
}

static int test_evidence_fields(void)
{
    cv_binding_hashes_t hashes;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    create_valid_hashes(&hashes);
    cv_verify_all_bindings(&hashes, bindings, &passed, &faults);

    ASSERT(bindings[0].from != NULL);
    ASSERT(bindings[0].to != NULL);
    ASSERT(strcmp(bindings[0].from, "data") == 0);

    return 1;
}

static int test_null_input(void)
{
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t passed;
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_verify_all_bindings(NULL, bindings, &passed, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_binding ===\n\n");

    RUN_TEST(test_all_bindings_valid);
    RUN_TEST(test_graph_connected_all_valid);
    RUN_TEST(test_binding_1_broken);
    RUN_TEST(test_binding_2_broken);
    RUN_TEST(test_all_bindings_broken);
    RUN_TEST(test_find_broken_first);
    RUN_TEST(test_find_broken_none);
    RUN_TEST(test_evidence_fields);
    RUN_TEST(test_null_input);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
