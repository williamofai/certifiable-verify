/**
 * @file test_report.c
 * @brief Unit tests for verification report generation
 * @traceability CV-MATH-001 S10
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* External declarations */
extern cv_result_t cv_report_init(cv_report_t *report,
                                   cv_mode_t mode,
                                   const uint8_t verifier_hash[32]);

extern cv_result_t cv_report_add_stage(cv_report_t *report,
                                        const cv_stage_result_t *stage_result);

extern cv_result_t cv_report_add_bindings(cv_report_t *report,
                                           const cv_binding_evidence_t bindings[CV_BINDING_COUNT],
                                           uint32_t bindings_passed);

extern cv_result_t cv_report_finalize(cv_report_t *report,
                                       uint64_t timestamp,
                                       cv_fault_flags_t *faults);

extern cv_result_t cv_report_to_json(const cv_report_t *report,
                                      char *json_out,
                                      size_t json_capacity,
                                      size_t *json_len_out);

extern cv_result_t cv_report_verify_hash(const cv_report_t *report,
                                          bool *valid_out,
                                          cv_fault_flags_t *faults);

extern bool cv_report_is_valid(const cv_report_t *report);
extern uint32_t cv_report_stage_count_passed(const cv_report_t *report);
extern uint32_t cv_report_binding_count_passed(const cv_report_t *report);
extern const char *cv_report_first_failure(const cv_report_t *report);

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
 * Test Helpers
 *============================================================================*/

static void setup_all_stages_valid(cv_report_t *report)
{
    cv_stage_result_t stage = {0};
    int i;

    stage.valid = true;
    stage.evidence.hash.type = CV_EVIDENCE_HASH;
    stage.evidence.hash.match = true;

    for (i = 0; i < CV_STAGE_COUNT - 1; i++) {  /* Exclude VERIFY */
        stage.stage = (cv_stage_t)i;
        cv_report_add_stage(report, &stage);
    }
}

static void setup_all_bindings_valid(cv_report_t *report)
{
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    int i;

    for (i = 0; i < CV_BINDING_COUNT; i++) {
        bindings[i].from = "test_from";
        bindings[i].to = "test_to";
        bindings[i].field = "test_field";
        bindings[i].valid = true;
        memset(bindings[i].expected, (uint8_t)i, 32);
        memset(bindings[i].actual, (uint8_t)i, 32);
    }

    cv_report_add_bindings(report, bindings, CV_BINDING_COUNT);
}

/*============================================================================
 * Initialization Tests
 *============================================================================*/

static int test_init_basic(void)
{
    cv_report_t report;
    uint8_t verifier_hash[32];
    
    memset(verifier_hash, 0xAA, 32);
    
    cv_result_t rc = cv_report_init(&report, CV_MODE_HASH_ONLY, verifier_hash);
    ASSERT(rc == CV_OK);
    ASSERT(report.mode == CV_MODE_HASH_ONLY);
    ASSERT(strcmp(report.version, "1.0.0") == 0);
    ASSERT(cv_hash_equal(report.verifier_hash, verifier_hash));

    return 1;
}

static int test_init_full_replay(void)
{
    cv_report_t report;
    
    cv_result_t rc = cv_report_init(&report, CV_MODE_FULL_REPLAY, NULL);
    ASSERT(rc == CV_OK);
    ASSERT(report.mode == CV_MODE_FULL_REPLAY);

    return 1;
}

static int test_init_null(void)
{
    cv_result_t rc = cv_report_init(NULL, CV_MODE_HASH_ONLY, NULL);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Stage Addition Tests
 *============================================================================*/

static int test_add_stage_basic(void)
{
    cv_report_t report;
    cv_stage_result_t stage = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    stage.stage = CV_STAGE_DATA;
    stage.valid = true;
    
    cv_result_t rc = cv_report_add_stage(&report, &stage);
    ASSERT(rc == CV_OK);
    ASSERT(report.stages[CV_STAGE_DATA].valid == true);
    ASSERT(report.stages_passed == 1);

    return 1;
}

static int test_add_stage_multiple(void)
{
    cv_report_t report;
    cv_stage_result_t stage = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    stage.valid = true;
    
    stage.stage = CV_STAGE_DATA;
    cv_report_add_stage(&report, &stage);
    
    stage.stage = CV_STAGE_TRAINING;
    cv_report_add_stage(&report, &stage);
    
    stage.stage = CV_STAGE_QUANT;
    stage.valid = false;  /* One failure */
    cv_report_add_stage(&report, &stage);

    ASSERT(report.stages_passed == 2);

    return 1;
}

static int test_add_stage_null(void)
{
    cv_report_t report;
    cv_stage_result_t stage = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    cv_result_t rc = cv_report_add_stage(NULL, &stage);
    ASSERT(rc == CV_ERR_NULL);
    
    rc = cv_report_add_stage(&report, NULL);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Binding Addition Tests
 *============================================================================*/

static int test_add_bindings_basic(void)
{
    cv_report_t report;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT] = {0};
    int i;
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    for (i = 0; i < CV_BINDING_COUNT; i++) {
        bindings[i].valid = true;
        bindings[i].from = "test";
        bindings[i].to = "test";
        bindings[i].field = "test";
    }
    
    cv_result_t rc = cv_report_add_bindings(&report, bindings, CV_BINDING_COUNT);
    ASSERT(rc == CV_OK);
    ASSERT(report.bindings_passed == CV_BINDING_COUNT);

    return 1;
}

static int test_add_bindings_partial(void)
{
    cv_report_t report;
    cv_binding_evidence_t bindings[CV_BINDING_COUNT] = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    bindings[0].valid = true;
    bindings[1].valid = false;
    bindings[2].valid = true;
    
    cv_result_t rc = cv_report_add_bindings(&report, bindings, 2);
    ASSERT(rc == CV_OK);
    ASSERT(report.bindings_passed == 2);

    return 1;
}

/*============================================================================
 * Finalize Tests
 *============================================================================*/

static int test_finalize_basic(void)
{
    cv_report_t report;
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    cv_result_t rc = cv_report_finalize(&report, 1705680000, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(report.timestamp == 1705680000);
    
    /* Report hash should be non-zero */
    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(report.report_hash, zero));

    return 1;
}

static int test_finalize_determinism(void)
{
    cv_report_t report1, report2;
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report1, CV_MODE_HASH_ONLY, NULL);
    cv_report_init(&report2, CV_MODE_HASH_ONLY, NULL);
    
    cv_report_finalize(&report1, 12345, &faults);
    cv_report_finalize(&report2, 12345, &faults);
    
    ASSERT(cv_hash_equal(report1.report_hash, report2.report_hash));

    return 1;
}

static int test_finalize_pipeline_valid(void)
{
    cv_report_t report;
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    setup_all_stages_valid(&report);
    setup_all_bindings_valid(&report);
    
    cv_report_finalize(&report, 12345, &faults);
    
    ASSERT(report.pipeline_valid == true);

    return 1;
}

static int test_finalize_pipeline_invalid_stage(void)
{
    cv_report_t report;
    cv_stage_result_t stage = {0};
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    /* Add one invalid stage */
    stage.stage = CV_STAGE_DATA;
    stage.valid = false;
    cv_report_add_stage(&report, &stage);
    
    setup_all_bindings_valid(&report);
    
    cv_report_finalize(&report, 12345, &faults);
    
    ASSERT(report.pipeline_valid == false);

    return 1;
}

/*============================================================================
 * JSON Generation Tests
 *============================================================================*/

static int test_json_basic(void)
{
    cv_report_t report;
    char json[8192];
    size_t json_len = 0;
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    cv_report_finalize(&report, 12345, &faults);
    
    cv_result_t rc = cv_report_to_json(&report, json, sizeof(json), &json_len);
    ASSERT(rc == CV_OK);
    ASSERT(json_len > 0);
    ASSERT(strstr(json, "\"version\"") != NULL);
    ASSERT(strstr(json, "\"stages\"") != NULL);
    ASSERT(strstr(json, "\"bindings\"") != NULL);

    return 1;
}

static int test_json_contains_mode(void)
{
    cv_report_t report;
    char json[8192];
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    cv_report_finalize(&report, 12345, &faults);
    cv_report_to_json(&report, json, sizeof(json), NULL);
    
    ASSERT(strstr(json, "\"hash_only\"") != NULL);
    
    cv_report_init(&report, CV_MODE_FULL_REPLAY, NULL);
    cv_report_finalize(&report, 12345, &faults);
    cv_report_to_json(&report, json, sizeof(json), NULL);
    
    ASSERT(strstr(json, "\"full_replay\"") != NULL);

    return 1;
}

static int test_json_overflow(void)
{
    cv_report_t report;
    char json[10];  /* Too small */
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    cv_report_finalize(&report, 12345, &faults);
    
    cv_result_t rc = cv_report_to_json(&report, json, sizeof(json), NULL);
    ASSERT(rc == CV_ERR_OVERFLOW);

    return 1;
}

/*============================================================================
 * Hash Verification Tests
 *============================================================================*/

static int test_verify_hash_valid(void)
{
    cv_report_t report;
    cv_fault_flags_t faults = {0};
    bool valid = false;
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    cv_report_finalize(&report, 12345, &faults);
    
    cv_result_t rc = cv_report_verify_hash(&report, &valid, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(valid == true);

    return 1;
}

static int test_verify_hash_tampered(void)
{
    cv_report_t report;
    cv_fault_flags_t faults = {0};
    bool valid = true;
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    cv_report_finalize(&report, 12345, &faults);
    
    /* Tamper with the report */
    report.timestamp = 99999;
    
    cv_result_t rc = cv_report_verify_hash(&report, &valid, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(valid == false);

    return 1;
}

/*============================================================================
 * Helper Function Tests
 *============================================================================*/

static int test_is_valid(void)
{
    cv_report_t report;
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    setup_all_stages_valid(&report);
    setup_all_bindings_valid(&report);
    cv_report_finalize(&report, 12345, &faults);
    
    ASSERT(cv_report_is_valid(&report) == true);
    ASSERT(cv_report_is_valid(NULL) == false);

    return 1;
}

static int test_stage_count_passed(void)
{
    cv_report_t report;
    cv_stage_result_t stage = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    stage.valid = true;
    stage.stage = CV_STAGE_DATA;
    cv_report_add_stage(&report, &stage);
    
    stage.stage = CV_STAGE_TRAINING;
    cv_report_add_stage(&report, &stage);
    
    ASSERT(cv_report_stage_count_passed(&report) == 2);
    ASSERT(cv_report_stage_count_passed(NULL) == 0);

    return 1;
}

static int test_first_failure_none(void)
{
    cv_report_t report;
    cv_fault_flags_t faults = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    setup_all_stages_valid(&report);
    setup_all_bindings_valid(&report);
    cv_report_finalize(&report, 12345, &faults);
    
    ASSERT(cv_report_first_failure(&report) == NULL);

    return 1;
}

static int test_first_failure_stage(void)
{
    cv_report_t report;
    cv_stage_result_t stage = {0};
    
    cv_report_init(&report, CV_MODE_HASH_ONLY, NULL);
    
    stage.stage = CV_STAGE_DATA;
    stage.valid = true;
    cv_report_add_stage(&report, &stage);
    
    stage.stage = CV_STAGE_TRAINING;
    stage.valid = false;  /* First failure */
    cv_report_add_stage(&report, &stage);
    
    const char *failure = cv_report_first_failure(&report);
    ASSERT(failure != NULL);
    ASSERT(strcmp(failure, "training") == 0);

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_report ===\n\n");

    printf("Initialization:\n");
    RUN_TEST(test_init_basic);
    RUN_TEST(test_init_full_replay);
    RUN_TEST(test_init_null);

    printf("\nStage Addition:\n");
    RUN_TEST(test_add_stage_basic);
    RUN_TEST(test_add_stage_multiple);
    RUN_TEST(test_add_stage_null);

    printf("\nBinding Addition:\n");
    RUN_TEST(test_add_bindings_basic);
    RUN_TEST(test_add_bindings_partial);

    printf("\nFinalize:\n");
    RUN_TEST(test_finalize_basic);
    RUN_TEST(test_finalize_determinism);
    RUN_TEST(test_finalize_pipeline_valid);
    RUN_TEST(test_finalize_pipeline_invalid_stage);

    printf("\nJSON Generation:\n");
    RUN_TEST(test_json_basic);
    RUN_TEST(test_json_contains_mode);
    RUN_TEST(test_json_overflow);

    printf("\nHash Verification:\n");
    RUN_TEST(test_verify_hash_valid);
    RUN_TEST(test_verify_hash_tampered);

    printf("\nHelpers:\n");
    RUN_TEST(test_is_valid);
    RUN_TEST(test_stage_count_passed);
    RUN_TEST(test_first_failure_none);
    RUN_TEST(test_first_failure_stage);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
