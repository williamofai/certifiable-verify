/**
 * @file test_training.c
 * @brief Unit tests for training proof verification
 * @traceability CV-MATH-001 S4
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* Training step structure (must match training.c) */
typedef struct {
    uint32_t epoch;
    uint32_t batch_idx;
    int32_t loss_q16;
    uint8_t weights_hash[32];
} cv_training_step_t;

/* Training proof structure */
typedef struct {
    uint8_t initial_weights_hash[32];
    uint8_t data_root[32];
    uint8_t hyperparams_hash[32];
    uint32_t epochs;
    uint32_t batches_per_epoch;
    const cv_training_step_t *steps;
    uint32_t step_count;
    uint8_t final_weights_hash[32];
    uint8_t proof_hash[32];
} cv_training_proof_t;

/* External declarations */
extern cv_result_t cv_hash_training_step(const cv_training_step_t *step,
                                          uint8_t hash_out[32],
                                          cv_fault_flags_t *faults);

extern cv_result_t cv_compute_training_genesis(const uint8_t initial_weights_hash[32],
                                                const uint8_t data_root[32],
                                                const uint8_t hyperparams_hash[32],
                                                uint8_t C0_out[32],
                                                cv_fault_flags_t *faults);

extern cv_result_t cv_extend_training_chain(const uint8_t C_prev[32],
                                             const uint8_t step_hash[32],
                                             uint8_t C_next[32],
                                             cv_fault_flags_t *faults);

extern cv_result_t cv_verify_training_hash(const cv_training_proof_t *proof,
                                            const uint8_t H_train_expected[32],
                                            cv_stage_result_t *result,
                                            cv_fault_flags_t *faults);

extern bool cv_verify_single_training_step(const uint8_t C_prev[32],
                                            const cv_training_step_t *step,
                                            const uint8_t C_expected[32],
                                            cv_fault_flags_t *faults);

extern uint32_t cv_expected_step_count(uint32_t epochs, uint32_t batches_per_epoch);
extern uint32_t cv_step_index(uint32_t epoch, uint32_t batch_idx, uint32_t batches_per_epoch);
extern uint32_t cv_check_loss_trajectory(const cv_training_step_t *steps,
                                          uint32_t step_count,
                                          int32_t tolerance_q16);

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
 * Step Hash Tests
 *============================================================================*/

static int test_step_hash_basic(void)
{
    cv_training_step_t step = {0};
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    step.epoch = 0;
    step.batch_idx = 0;
    step.loss_q16 = 0x10000;  /* 1.0 in Q16.16 */
    memset(step.weights_hash, 0xAA, 32);

    cv_result_t rc = cv_hash_training_step(&step, hash, &faults);
    ASSERT(rc == CV_OK);

    /* Hash should be non-zero */
    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(hash, zero));

    return 1;
}

static int test_step_hash_determinism(void)
{
    cv_training_step_t step = {0};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};

    step.epoch = 5;
    step.batch_idx = 10;
    step.loss_q16 = 0x8000;  /* 0.5 in Q16.16 */
    memset(step.weights_hash, 0xBB, 32);

    cv_hash_training_step(&step, hash1, &faults);
    cv_hash_training_step(&step, hash2, &faults);

    ASSERT(cv_hash_equal(hash1, hash2));

    return 1;
}

static int test_step_hash_epoch_sensitive(void)
{
    cv_training_step_t step1 = {0}, step2 = {0};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};

    step1.epoch = 0;
    step2.epoch = 1;
    step1.batch_idx = step2.batch_idx = 0;
    step1.loss_q16 = step2.loss_q16 = 0x10000;
    memset(step1.weights_hash, 0xCC, 32);
    memset(step2.weights_hash, 0xCC, 32);

    cv_hash_training_step(&step1, hash1, &faults);
    cv_hash_training_step(&step2, hash2, &faults);

    ASSERT(!cv_hash_equal(hash1, hash2));

    return 1;
}

static int test_step_hash_loss_sensitive(void)
{
    cv_training_step_t step1 = {0}, step2 = {0};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};

    step1.epoch = step2.epoch = 0;
    step1.batch_idx = step2.batch_idx = 0;
    step1.loss_q16 = 0x10000;  /* 1.0 */
    step2.loss_q16 = 0x20000;  /* 2.0 */
    memset(step1.weights_hash, 0xDD, 32);
    memset(step2.weights_hash, 0xDD, 32);

    cv_hash_training_step(&step1, hash1, &faults);
    cv_hash_training_step(&step2, hash2, &faults);

    ASSERT(!cv_hash_equal(hash1, hash2));

    return 1;
}

/*============================================================================
 * Genesis Tests
 *============================================================================*/

static int test_genesis_basic(void)
{
    uint8_t init_weights[32], data_root[32], hyperparams[32];
    uint8_t C0[32];
    cv_fault_flags_t faults = {0};

    memset(init_weights, 0x11, 32);
    memset(data_root, 0x22, 32);
    memset(hyperparams, 0x33, 32);

    cv_result_t rc = cv_compute_training_genesis(init_weights, data_root, hyperparams, C0, &faults);
    ASSERT(rc == CV_OK);

    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(C0, zero));

    return 1;
}

static int test_genesis_determinism(void)
{
    uint8_t init_weights[32], data_root[32], hyperparams[32];
    uint8_t C0_1[32], C0_2[32];
    cv_fault_flags_t faults = {0};

    memset(init_weights, 0x44, 32);
    memset(data_root, 0x55, 32);
    memset(hyperparams, 0x66, 32);

    cv_compute_training_genesis(init_weights, data_root, hyperparams, C0_1, &faults);
    cv_compute_training_genesis(init_weights, data_root, hyperparams, C0_2, &faults);

    ASSERT(cv_hash_equal(C0_1, C0_2));

    return 1;
}

static int test_genesis_data_root_sensitive(void)
{
    uint8_t init_weights[32], data_root1[32], data_root2[32], hyperparams[32];
    uint8_t C0_1[32], C0_2[32];
    cv_fault_flags_t faults = {0};

    memset(init_weights, 0x77, 32);
    memset(data_root1, 0x88, 32);
    memset(data_root2, 0x99, 32);
    memset(hyperparams, 0xAA, 32);

    cv_compute_training_genesis(init_weights, data_root1, hyperparams, C0_1, &faults);
    cv_compute_training_genesis(init_weights, data_root2, hyperparams, C0_2, &faults);

    ASSERT(!cv_hash_equal(C0_1, C0_2));

    return 1;
}

/*============================================================================
 * Chain Extension Tests
 *============================================================================*/

static int test_extend_basic(void)
{
    uint8_t C_prev[32], step_hash[32], C_next[32];
    cv_fault_flags_t faults = {0};

    memset(C_prev, 0x11, 32);
    memset(step_hash, 0x22, 32);

    cv_result_t rc = cv_extend_training_chain(C_prev, step_hash, C_next, &faults);
    ASSERT(rc == CV_OK);

    ASSERT(!cv_hash_equal(C_next, C_prev));
    ASSERT(!cv_hash_equal(C_next, step_hash));

    return 1;
}

static int test_extend_determinism(void)
{
    uint8_t C_prev[32], step_hash[32];
    uint8_t C_next1[32], C_next2[32];
    cv_fault_flags_t faults = {0};

    memset(C_prev, 0x33, 32);
    memset(step_hash, 0x44, 32);

    cv_extend_training_chain(C_prev, step_hash, C_next1, &faults);
    cv_extend_training_chain(C_prev, step_hash, C_next2, &faults);

    ASSERT(cv_hash_equal(C_next1, C_next2));

    return 1;
}

static int test_chain_order_matters(void)
{
    uint8_t C0[32];
    uint8_t step_a[32], step_b[32];
    uint8_t C1[32], C2[32];
    cv_fault_flags_t faults = {0};

    memset(C0, 0x00, 32);
    memset(step_a, 0xAA, 32);
    memset(step_b, 0xBB, 32);

    /* Chain 1: C0 -> step_a -> step_b */
    cv_extend_training_chain(C0, step_a, C1, &faults);
    cv_extend_training_chain(C1, step_b, C1, &faults);

    /* Chain 2: C0 -> step_b -> step_a */
    cv_extend_training_chain(C0, step_b, C2, &faults);
    cv_extend_training_chain(C2, step_a, C2, &faults);

    ASSERT(!cv_hash_equal(C1, C2));

    return 1;
}

/*============================================================================
 * Full Proof Verification Tests
 *============================================================================*/

static int test_verify_proof_valid(void)
{
    cv_training_step_t steps[4];
    cv_training_proof_t proof = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};
    uint8_t C[32], step_hash[32];
    int i;

    /* Setup proof */
    memset(proof.initial_weights_hash, 0x11, 32);
    memset(proof.data_root, 0x22, 32);
    memset(proof.hyperparams_hash, 0x33, 32);
    proof.epochs = 2;
    proof.batches_per_epoch = 2;
    proof.steps = steps;
    proof.step_count = 4;

    /* Create steps */
    for (i = 0; i < 4; i++) {
        steps[i].epoch = (uint32_t)(i / 2);
        steps[i].batch_idx = (uint32_t)(i % 2);
        steps[i].loss_q16 = 0x10000 - i * 0x1000;  /* Decreasing loss */
        memset(steps[i].weights_hash, (uint8_t)(0x40 + i), 32);
    }

    /* Set final weights to match last step */
    memcpy(proof.final_weights_hash, steps[3].weights_hash, 32);

    /* Compute expected proof hash */
    cv_compute_training_genesis(proof.initial_weights_hash, proof.data_root,
                                 proof.hyperparams_hash, C, &faults);
    for (i = 0; i < 4; i++) {
        cv_hash_training_step(&steps[i], step_hash, &faults);
        cv_extend_training_chain(C, step_hash, C, &faults);
    }

    /* Verify */
    cv_result_t rc = cv_verify_training_hash(&proof, C, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == true);
    ASSERT(result.evidence.chain.verified == 4);

    return 1;
}

static int test_verify_proof_invalid_hash(void)
{
    cv_training_step_t steps[2];
    cv_training_proof_t proof = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};
    uint8_t wrong_hash[32];

    /* Setup proof */
    memset(proof.initial_weights_hash, 0x11, 32);
    memset(proof.data_root, 0x22, 32);
    memset(proof.hyperparams_hash, 0x33, 32);
    proof.epochs = 1;
    proof.batches_per_epoch = 2;
    proof.steps = steps;
    proof.step_count = 2;

    steps[0].epoch = 0; steps[0].batch_idx = 0;
    steps[0].loss_q16 = 0x10000;
    memset(steps[0].weights_hash, 0x44, 32);

    steps[1].epoch = 0; steps[1].batch_idx = 1;
    steps[1].loss_q16 = 0x8000;
    memset(steps[1].weights_hash, 0x55, 32);

    memcpy(proof.final_weights_hash, steps[1].weights_hash, 32);

    /* Use wrong expected hash */
    memset(wrong_hash, 0xFF, 32);

    cv_result_t rc = cv_verify_training_hash(&proof, wrong_hash, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == false);

    return 1;
}

static int test_verify_proof_empty(void)
{
    cv_training_proof_t proof = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};
    uint8_t C0[32];

    /* Empty proof - just genesis */
    memset(proof.initial_weights_hash, 0x11, 32);
    memset(proof.data_root, 0x22, 32);
    memset(proof.hyperparams_hash, 0x33, 32);
    proof.epochs = 0;
    proof.batches_per_epoch = 0;
    proof.steps = NULL;
    proof.step_count = 0;

    /* Expected hash is just genesis */
    cv_compute_training_genesis(proof.initial_weights_hash, proof.data_root,
                                 proof.hyperparams_hash, C0, &faults);

    cv_result_t rc = cv_verify_training_hash(&proof, C0, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == true);

    return 1;
}

/*============================================================================
 * Helper Function Tests
 *============================================================================*/

static int test_expected_step_count(void)
{
    ASSERT(cv_expected_step_count(10, 100) == 1000);
    ASSERT(cv_expected_step_count(1, 1) == 1);
    ASSERT(cv_expected_step_count(0, 100) == 0);

    return 1;
}

static int test_step_index(void)
{
    ASSERT(cv_step_index(0, 0, 10) == 0);
    ASSERT(cv_step_index(0, 5, 10) == 5);
    ASSERT(cv_step_index(1, 0, 10) == 10);
    ASSERT(cv_step_index(2, 3, 10) == 23);

    return 1;
}

static int test_loss_trajectory_decreasing(void)
{
    cv_training_step_t steps[4];
    int i;

    for (i = 0; i < 4; i++) {
        steps[i].loss_q16 = 0x40000 - i * 0x10000;  /* 4.0, 3.0, 2.0, 1.0 */
    }

    uint32_t violations = cv_check_loss_trajectory(steps, 4, 0);
    ASSERT(violations == 0);

    return 1;
}

static int test_loss_trajectory_increasing(void)
{
    cv_training_step_t steps[4];
    int i;

    for (i = 0; i < 4; i++) {
        steps[i].loss_q16 = 0x10000 + i * 0x10000;  /* 1.0, 2.0, 3.0, 4.0 */
    }

    uint32_t violations = cv_check_loss_trajectory(steps, 4, 0);
    ASSERT(violations == 3);  /* 3 increases */

    return 1;
}

/*============================================================================
 * Error Handling Tests
 *============================================================================*/

static int test_step_hash_null(void)
{
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_hash_training_step(NULL, hash, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

static int test_genesis_null(void)
{
    uint8_t hash[32] = {0};
    uint8_t C0[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_compute_training_genesis(NULL, hash, hash, C0, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

static int test_extend_null(void)
{
    uint8_t hash[32] = {0};
    uint8_t C_next[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_extend_training_chain(NULL, hash, C_next, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_training ===\n\n");

    printf("Step Hash:\n");
    RUN_TEST(test_step_hash_basic);
    RUN_TEST(test_step_hash_determinism);
    RUN_TEST(test_step_hash_epoch_sensitive);
    RUN_TEST(test_step_hash_loss_sensitive);

    printf("\nGenesis:\n");
    RUN_TEST(test_genesis_basic);
    RUN_TEST(test_genesis_determinism);
    RUN_TEST(test_genesis_data_root_sensitive);

    printf("\nChain Extension:\n");
    RUN_TEST(test_extend_basic);
    RUN_TEST(test_extend_determinism);
    RUN_TEST(test_chain_order_matters);

    printf("\nProof Verification:\n");
    RUN_TEST(test_verify_proof_valid);
    RUN_TEST(test_verify_proof_invalid_hash);
    RUN_TEST(test_verify_proof_empty);

    printf("\nHelper Functions:\n");
    RUN_TEST(test_expected_step_count);
    RUN_TEST(test_step_index);
    RUN_TEST(test_loss_trajectory_decreasing);
    RUN_TEST(test_loss_trajectory_increasing);

    printf("\nError Handling:\n");
    RUN_TEST(test_step_hash_null);
    RUN_TEST(test_genesis_null);
    RUN_TEST(test_extend_null);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
