/**
 * @file test_replay.c
 * @brief Unit tests for full deterministic replay
 * @traceability CV-MATH-001 S11
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* Replay structures (must match replay.c) */
typedef enum {
    CV_REPLAY_DATA = 0,
    CV_REPLAY_TRAINING,
    CV_REPLAY_QUANT,
    CV_REPLAY_DEPLOY,
    CV_REPLAY_INFERENCE,
    CV_REPLAY_MONITOR
} cv_replay_stage_t;

#define CV_REPLAY_STAGE_COUNT 6

typedef struct {
    bool enable_data_replay;
    bool enable_training_replay;
    bool enable_quant_replay;
    bool enable_deploy_replay;
    bool enable_inference_replay;
    bool enable_monitor_replay;
    uint64_t max_training_steps;
    uint64_t max_inference_samples;
    bool verbose;
} cv_replay_config_t;

typedef struct {
    cv_replay_stage_t stage;
    bool completed;
    bool match;
    uint8_t expected_hash[32];
    uint8_t computed_hash[32];
    uint64_t steps_executed;
    uint64_t duration_us;
    const char *error_message;
} cv_replay_stage_result_t;

typedef struct {
    cv_replay_stage_result_t stages[CV_REPLAY_STAGE_COUNT];
    uint32_t stages_completed;
    uint32_t stages_matched;
    bool all_matched;
    uint64_t total_duration_us;
} cv_replay_result_t;

/* External declarations */
extern void cv_replay_config_default(cv_replay_config_t *config);
extern void cv_replay_config_hash_only(cv_replay_config_t *config);
extern void cv_replay_result_init(cv_replay_result_t *result);

extern cv_result_t cv_replay_data(const cv_batch_info_t *batches,
                                   uint32_t batch_count,
                                   const uint8_t expected_merkle_root[32],
                                   cv_replay_stage_result_t *result,
                                   cv_fault_flags_t *faults);

extern cv_result_t cv_replay_training(const void *training_config,
                                       const uint8_t expected_chain_hash[32],
                                       cv_replay_stage_result_t *result,
                                       cv_fault_flags_t *faults);

extern cv_result_t cv_replay_quant(const void *quant_config,
                                    const uint8_t expected_output_hash[32],
                                    cv_replay_stage_result_t *result,
                                    cv_fault_flags_t *faults);

extern bool cv_replay_is_supported(void);
extern bool cv_replay_data_is_supported(void);

/* External from provenance.c */
extern cv_result_t cv_hash_batch(uint32_t epoch, uint32_t batch_idx,
                                  uint32_t sample_count, const uint8_t *samples,
                                  size_t samples_len, uint8_t hash_out[32],
                                  cv_fault_flags_t *faults);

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
 * Configuration Tests
 *============================================================================*/

static int test_config_default(void)
{
    cv_replay_config_t config;
    
    cv_replay_config_default(&config);
    
    ASSERT(config.enable_data_replay == true);
    ASSERT(config.enable_training_replay == true);
    ASSERT(config.enable_quant_replay == true);
    ASSERT(config.enable_deploy_replay == true);
    ASSERT(config.enable_inference_replay == true);
    ASSERT(config.enable_monitor_replay == true);
    ASSERT(config.verbose == false);

    return 1;
}

static int test_config_hash_only(void)
{
    cv_replay_config_t config;
    
    cv_replay_config_hash_only(&config);
    
    ASSERT(config.enable_data_replay == false);
    ASSERT(config.enable_training_replay == false);
    ASSERT(config.enable_quant_replay == false);
    ASSERT(config.enable_deploy_replay == false);
    ASSERT(config.enable_inference_replay == false);
    ASSERT(config.enable_monitor_replay == false);

    return 1;
}

static int test_config_null(void)
{
    /* Should not crash */
    cv_replay_config_default(NULL);
    cv_replay_config_hash_only(NULL);

    return 1;
}

/*============================================================================
 * Result Initialization Tests
 *============================================================================*/

static int test_result_init(void)
{
    cv_replay_result_t result;
    
    cv_replay_result_init(&result);
    
    ASSERT(result.stages_completed == 0);
    ASSERT(result.stages_matched == 0);
    ASSERT(result.all_matched == false);
    ASSERT(result.total_duration_us == 0);
    
    /* Check all stages initialized */
    for (int i = 0; i < CV_REPLAY_STAGE_COUNT; i++) {
        ASSERT(result.stages[i].stage == (cv_replay_stage_t)i);
        ASSERT(result.stages[i].completed == false);
        ASSERT(result.stages[i].match == false);
    }

    return 1;
}

static int test_result_init_null(void)
{
    /* Should not crash */
    cv_replay_result_init(NULL);

    return 1;
}

/*============================================================================
 * Data Replay Tests (Fully Implemented)
 *============================================================================*/

static int test_data_replay_valid(void)
{
    cv_batch_info_t batches[4];
    uint8_t samples[4][64];
    uint8_t batch_hashes[4][32];
    uint8_t expected_root[32];
    cv_replay_stage_result_t result;
    cv_fault_flags_t faults = {0};
    int i;

    /* Setup batches */
    for (i = 0; i < 4; i++) {
        memset(samples[i], (uint8_t)(i + 0x10), 64);
        batches[i].epoch = 0;
        batches[i].batch_idx = (uint32_t)i;
        batches[i].sample_count = 1;
        batches[i].samples = samples[i];
        batches[i].samples_len = 64;

        /* Compute expected batch hashes */
        cv_hash_batch(0, (uint32_t)i, 1, samples[i], 64, batch_hashes[i], &faults);
    }

    /* Compute expected Merkle root */
    cv_merkle_root((const uint8_t (*)[32])batch_hashes, 4, expected_root, &faults);

    /* Run replay */
    cv_result_t rc = cv_replay_data(batches, 4, expected_root, &result, &faults);
    
    ASSERT(rc == CV_OK);
    ASSERT(result.completed == true);
    ASSERT(result.match == true);
    ASSERT(result.steps_executed == 4);

    return 1;
}

static int test_data_replay_mismatch(void)
{
    cv_batch_info_t batches[2];
    uint8_t samples[2][32];
    uint8_t wrong_root[32];
    cv_replay_stage_result_t result;
    cv_fault_flags_t faults = {0};

    /* Setup batches */
    memset(samples[0], 0xAA, 32);
    memset(samples[1], 0xBB, 32);
    
    batches[0].epoch = 0;
    batches[0].batch_idx = 0;
    batches[0].sample_count = 1;
    batches[0].samples = samples[0];
    batches[0].samples_len = 32;
    
    batches[1].epoch = 0;
    batches[1].batch_idx = 1;
    batches[1].sample_count = 1;
    batches[1].samples = samples[1];
    batches[1].samples_len = 32;

    /* Use wrong expected root */
    memset(wrong_root, 0xFF, 32);

    cv_result_t rc = cv_replay_data(batches, 2, wrong_root, &result, &faults);
    
    ASSERT(rc == CV_OK);
    ASSERT(result.completed == true);
    ASSERT(result.match == false);

    return 1;
}

static int test_data_replay_empty(void)
{
    uint8_t expected_root[32] = {0};
    cv_replay_stage_result_t result;
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_replay_data(NULL, 0, expected_root, &result, &faults);
    
    ASSERT(rc == CV_ERR_NULL);
    ASSERT(result.completed == false);

    return 1;
}

static int test_data_replay_null_expected(void)
{
    cv_batch_info_t batch = {0};
    cv_replay_stage_result_t result;
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_replay_data(&batch, 1, NULL, &result, &faults);
    
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Training Replay Tests (Stub)
 *============================================================================*/

static int test_training_replay_not_implemented(void)
{
    uint8_t expected[32] = {0};
    cv_replay_stage_result_t result;
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_replay_training(NULL, expected, &result, &faults);
    
    ASSERT(rc == CV_OK);
    ASSERT(result.completed == false);
    ASSERT(result.error_message != NULL);

    return 1;
}

static int test_training_replay_null(void)
{
    cv_replay_stage_result_t result;
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_replay_training(NULL, NULL, &result, &faults);
    
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Quant Replay Tests (Stub)
 *============================================================================*/

static int test_quant_replay_not_implemented(void)
{
    uint8_t expected[32] = {0};
    cv_replay_stage_result_t result;
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_replay_quant(NULL, expected, &result, &faults);
    
    ASSERT(rc == CV_OK);
    ASSERT(result.completed == false);
    ASSERT(result.error_message != NULL);

    return 1;
}

/*============================================================================
 * Support Detection Tests
 *============================================================================*/

static int test_is_supported(void)
{
    /* Full replay not yet supported */
    ASSERT(cv_replay_is_supported() == false);

    return 1;
}

static int test_data_is_supported(void)
{
    /* Data replay IS supported */
    ASSERT(cv_replay_data_is_supported() == true);

    return 1;
}

/*============================================================================
 * Determinism Tests
 *============================================================================*/

static int test_data_replay_determinism(void)
{
    cv_batch_info_t batches[2];
    uint8_t samples[2][32];
    uint8_t batch_hashes[2][32];
    uint8_t expected_root[32];
    cv_replay_stage_result_t result1, result2;
    cv_fault_flags_t faults = {0};

    /* Setup batches */
    memset(samples[0], 0x11, 32);
    memset(samples[1], 0x22, 32);
    
    batches[0].epoch = 0;
    batches[0].batch_idx = 0;
    batches[0].sample_count = 1;
    batches[0].samples = samples[0];
    batches[0].samples_len = 32;
    
    batches[1].epoch = 0;
    batches[1].batch_idx = 1;
    batches[1].sample_count = 1;
    batches[1].samples = samples[1];
    batches[1].samples_len = 32;

    /* Compute expected root */
    cv_hash_batch(0, 0, 1, samples[0], 32, batch_hashes[0], &faults);
    cv_hash_batch(0, 1, 1, samples[1], 32, batch_hashes[1], &faults);
    cv_merkle_root((const uint8_t (*)[32])batch_hashes, 2, expected_root, &faults);

    /* Run replay twice */
    cv_replay_data(batches, 2, expected_root, &result1, &faults);
    cv_replay_data(batches, 2, expected_root, &result2, &faults);

    /* Results should be identical */
    ASSERT(result1.match == result2.match);
    ASSERT(cv_hash_equal(result1.computed_hash, result2.computed_hash));

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_replay ===\n\n");

    printf("Configuration:\n");
    RUN_TEST(test_config_default);
    RUN_TEST(test_config_hash_only);
    RUN_TEST(test_config_null);

    printf("\nResult Initialization:\n");
    RUN_TEST(test_result_init);
    RUN_TEST(test_result_init_null);

    printf("\nData Replay:\n");
    RUN_TEST(test_data_replay_valid);
    RUN_TEST(test_data_replay_mismatch);
    RUN_TEST(test_data_replay_empty);
    RUN_TEST(test_data_replay_null_expected);

    printf("\nTraining Replay:\n");
    RUN_TEST(test_training_replay_not_implemented);
    RUN_TEST(test_training_replay_null);

    printf("\nQuant Replay:\n");
    RUN_TEST(test_quant_replay_not_implemented);

    printf("\nSupport Detection:\n");
    RUN_TEST(test_is_supported);
    RUN_TEST(test_data_is_supported);

    printf("\nDeterminism:\n");
    RUN_TEST(test_data_replay_determinism);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
