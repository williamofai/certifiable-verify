/**
 * @file test_ledger.c
 * @brief Unit tests for ledger chain verification
 * @traceability CV-MATH-001 §8
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* External declarations for ledger functions */
extern cv_result_t cv_compute_genesis(const uint8_t bundle_root[32],
                                       const uint8_t policy_hash[32],
                                       uint8_t L0_out[32],
                                       cv_fault_flags_t *faults);

extern cv_result_t cv_extend_chain(const uint8_t L_prev[32],
                                    const uint8_t entry_hash[32],
                                    uint8_t L_next[32],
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
 * Genesis Tests
 * @traceability CV-MATH-001 §8.3
 *============================================================================*/

static int test_genesis_basic(void)
{
    uint8_t bundle_root[32];
    uint8_t policy_hash[32];
    uint8_t L0[32];
    cv_fault_flags_t faults = {0};

    memset(bundle_root, 0xAA, 32);
    memset(policy_hash, 0xBB, 32);

    cv_result_t rc = cv_compute_genesis(bundle_root, policy_hash, L0, &faults);
    ASSERT(rc == CV_OK);

    /* L0 should be non-zero */
    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(L0, zero));

    return 1;
}

static int test_genesis_determinism(void)
{
    uint8_t bundle_root[32];
    uint8_t policy_hash[32];
    uint8_t L0_1[32], L0_2[32];
    cv_fault_flags_t faults = {0};

    memset(bundle_root, 0x12, 32);
    memset(policy_hash, 0x34, 32);

    cv_compute_genesis(bundle_root, policy_hash, L0_1, &faults);
    cv_compute_genesis(bundle_root, policy_hash, L0_2, &faults);

    ASSERT(cv_hash_equal(L0_1, L0_2));

    return 1;
}

static int test_genesis_different_roots(void)
{
    uint8_t bundle_root1[32], bundle_root2[32];
    uint8_t policy_hash[32];
    uint8_t L0_1[32], L0_2[32];
    cv_fault_flags_t faults = {0};

    memset(bundle_root1, 0x11, 32);
    memset(bundle_root2, 0x22, 32);
    memset(policy_hash, 0x33, 32);

    cv_compute_genesis(bundle_root1, policy_hash, L0_1, &faults);
    cv_compute_genesis(bundle_root2, policy_hash, L0_2, &faults);

    /* Different bundle roots should produce different genesis */
    ASSERT(!cv_hash_equal(L0_1, L0_2));

    return 1;
}

static int test_genesis_different_policies(void)
{
    uint8_t bundle_root[32];
    uint8_t policy_hash1[32], policy_hash2[32];
    uint8_t L0_1[32], L0_2[32];
    cv_fault_flags_t faults = {0};

    memset(bundle_root, 0x44, 32);
    memset(policy_hash1, 0x55, 32);
    memset(policy_hash2, 0x66, 32);

    cv_compute_genesis(bundle_root, policy_hash1, L0_1, &faults);
    cv_compute_genesis(bundle_root, policy_hash2, L0_2, &faults);

    /* Different policy hashes should produce different genesis */
    ASSERT(!cv_hash_equal(L0_1, L0_2));

    return 1;
}

/*============================================================================
 * Chain Extension Tests
 * @traceability CV-MATH-001 §8.5
 *============================================================================*/

static int test_extend_basic(void)
{
    uint8_t L_prev[32];
    uint8_t entry_hash[32];
    uint8_t L_next[32];
    cv_fault_flags_t faults = {0};

    memset(L_prev, 0x01, 32);
    memset(entry_hash, 0x02, 32);

    cv_result_t rc = cv_extend_chain(L_prev, entry_hash, L_next, &faults);
    ASSERT(rc == CV_OK);

    /* L_next should be different from L_prev */
    ASSERT(!cv_hash_equal(L_next, L_prev));

    /* L_next should be different from entry_hash */
    ASSERT(!cv_hash_equal(L_next, entry_hash));

    return 1;
}

static int test_extend_determinism(void)
{
    uint8_t L_prev[32];
    uint8_t entry_hash[32];
    uint8_t L_next1[32], L_next2[32];
    cv_fault_flags_t faults = {0};

    memset(L_prev, 0xAB, 32);
    memset(entry_hash, 0xCD, 32);

    cv_extend_chain(L_prev, entry_hash, L_next1, &faults);
    cv_extend_chain(L_prev, entry_hash, L_next2, &faults);

    ASSERT(cv_hash_equal(L_next1, L_next2));

    return 1;
}

static int test_extend_different_entries(void)
{
    uint8_t L_prev[32];
    uint8_t entry1[32], entry2[32];
    uint8_t L_next1[32], L_next2[32];
    cv_fault_flags_t faults = {0};

    memset(L_prev, 0x10, 32);
    memset(entry1, 0x20, 32);
    memset(entry2, 0x30, 32);

    cv_extend_chain(L_prev, entry1, L_next1, &faults);
    cv_extend_chain(L_prev, entry2, L_next2, &faults);

    /* Different entries should produce different chain states */
    ASSERT(!cv_hash_equal(L_next1, L_next2));

    return 1;
}

static int test_extend_different_prev(void)
{
    uint8_t L_prev1[32], L_prev2[32];
    uint8_t entry_hash[32];
    uint8_t L_next1[32], L_next2[32];
    cv_fault_flags_t faults = {0};

    memset(L_prev1, 0xA0, 32);
    memset(L_prev2, 0xB0, 32);
    memset(entry_hash, 0xC0, 32);

    cv_extend_chain(L_prev1, entry_hash, L_next1, &faults);
    cv_extend_chain(L_prev2, entry_hash, L_next2, &faults);

    /* Different previous states should produce different results */
    ASSERT(!cv_hash_equal(L_next1, L_next2));

    return 1;
}

/*============================================================================
 * Chain Construction Tests
 *============================================================================*/

static int test_chain_multiple_entries(void)
{
    uint8_t bundle_root[32], policy_hash[32];
    uint8_t L[32];
    uint8_t entry_hashes[5][32];
    cv_fault_flags_t faults = {0};
    int i;

    memset(bundle_root, 0x11, 32);
    memset(policy_hash, 0x22, 32);

    /* Create entry hashes */
    for (i = 0; i < 5; i++) {
        memset(entry_hashes[i], (uint8_t)(i + 0x30), 32);
    }

    /* Build chain */
    cv_compute_genesis(bundle_root, policy_hash, L, &faults);

    for (i = 0; i < 5; i++) {
        cv_extend_chain(L, entry_hashes[i], L, &faults);
    }

    /* Final L should be non-zero */
    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(L, zero));

    return 1;
}

static int test_chain_order_matters(void)
{
    uint8_t bundle_root[32], policy_hash[32];
    uint8_t L1[32], L2[32];
    uint8_t entry_a[32], entry_b[32];
    cv_fault_flags_t faults = {0};

    memset(bundle_root, 0x44, 32);
    memset(policy_hash, 0x55, 32);
    memset(entry_a, 0xAA, 32);
    memset(entry_b, 0xBB, 32);

    /* Chain 1: genesis -> A -> B */
    cv_compute_genesis(bundle_root, policy_hash, L1, &faults);
    cv_extend_chain(L1, entry_a, L1, &faults);
    cv_extend_chain(L1, entry_b, L1, &faults);

    /* Chain 2: genesis -> B -> A */
    cv_compute_genesis(bundle_root, policy_hash, L2, &faults);
    cv_extend_chain(L2, entry_b, L2, &faults);
    cv_extend_chain(L2, entry_a, L2, &faults);

    /* Different order should produce different final state */
    ASSERT(!cv_hash_equal(L1, L2));

    return 1;
}

static int test_chain_reproducibility(void)
{
    uint8_t bundle_root[32], policy_hash[32];
    uint8_t L1[32], L2[32];
    uint8_t entries[3][32];
    cv_fault_flags_t faults = {0};
    int i;

    memset(bundle_root, 0x66, 32);
    memset(policy_hash, 0x77, 32);

    for (i = 0; i < 3; i++) {
        memset(entries[i], (uint8_t)(i + 0x88), 32);
    }

    /* Build chain twice */
    cv_compute_genesis(bundle_root, policy_hash, L1, &faults);
    for (i = 0; i < 3; i++) {
        cv_extend_chain(L1, entries[i], L1, &faults);
    }

    cv_compute_genesis(bundle_root, policy_hash, L2, &faults);
    for (i = 0; i < 3; i++) {
        cv_extend_chain(L2, entries[i], L2, &faults);
    }

    /* Same inputs should produce same final state */
    ASSERT(cv_hash_equal(L1, L2));

    return 1;
}

/*============================================================================
 * Domain Separation Tests
 *============================================================================*/

static int test_domain_separation_genesis_vs_extend(void)
{
    uint8_t input1[32], input2[32];
    uint8_t genesis_result[32];
    uint8_t extend_result[32];
    cv_fault_flags_t faults = {0};

    /* Use same input bytes for both operations */
    memset(input1, 0xDE, 32);
    memset(input2, 0xAD, 32);

    cv_compute_genesis(input1, input2, genesis_result, &faults);
    cv_extend_chain(input1, input2, extend_result, &faults);

    /* Genesis and extend should produce different results
       due to domain separation tags */
    ASSERT(!cv_hash_equal(genesis_result, extend_result));

    return 1;
}

/*============================================================================
 * Error Handling Tests
 *============================================================================*/

static int test_genesis_null_inputs(void)
{
    uint8_t bundle_root[32] = {0};
    uint8_t policy_hash[32] = {0};
    uint8_t L0[32];
    cv_fault_flags_t faults = {0};

    /* NULL bundle_root */
    cv_result_t rc = cv_compute_genesis(NULL, policy_hash, L0, &faults);
    ASSERT(rc == CV_ERR_NULL);

    /* NULL policy_hash */
    rc = cv_compute_genesis(bundle_root, NULL, L0, &faults);
    ASSERT(rc == CV_ERR_NULL);

    /* NULL output */
    rc = cv_compute_genesis(bundle_root, policy_hash, NULL, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

static int test_extend_null_inputs(void)
{
    uint8_t L_prev[32] = {0};
    uint8_t entry_hash[32] = {0};
    uint8_t L_next[32];
    cv_fault_flags_t faults = {0};

    /* NULL L_prev */
    cv_result_t rc = cv_extend_chain(NULL, entry_hash, L_next, &faults);
    ASSERT(rc == CV_ERR_NULL);

    /* NULL entry_hash */
    rc = cv_extend_chain(L_prev, NULL, L_next, &faults);
    ASSERT(rc == CV_ERR_NULL);

    /* NULL output */
    rc = cv_extend_chain(L_prev, entry_hash, NULL, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_ledger ===\n\n");

    /* Genesis tests */
    printf("Genesis:\n");
    RUN_TEST(test_genesis_basic);
    RUN_TEST(test_genesis_determinism);
    RUN_TEST(test_genesis_different_roots);
    RUN_TEST(test_genesis_different_policies);

    /* Chain extension tests */
    printf("\nChain Extension:\n");
    RUN_TEST(test_extend_basic);
    RUN_TEST(test_extend_determinism);
    RUN_TEST(test_extend_different_entries);
    RUN_TEST(test_extend_different_prev);

    /* Chain construction tests */
    printf("\nChain Construction:\n");
    RUN_TEST(test_chain_multiple_entries);
    RUN_TEST(test_chain_order_matters);
    RUN_TEST(test_chain_reproducibility);

    /* Domain separation tests */
    printf("\nDomain Separation:\n");
    RUN_TEST(test_domain_separation_genesis_vs_extend);

    /* Error handling tests */
    printf("\nError Handling:\n");
    RUN_TEST(test_genesis_null_inputs);
    RUN_TEST(test_extend_null_inputs);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
