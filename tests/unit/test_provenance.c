/**
 * @file test_provenance.c
 * @brief Unit tests for data provenance verification
 * @traceability CV-MATH-001 §3
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* External declarations for provenance functions */
extern cv_result_t cv_hash_batch(uint32_t epoch, uint32_t batch_idx,
                                  uint32_t sample_count, const uint8_t *samples,
                                  size_t samples_len, uint8_t hash_out[32],
                                  cv_fault_flags_t *faults);

extern cv_result_t cv_verify_data_from_hashes(const uint8_t (*batch_hashes)[32],
                                               uint32_t batch_count,
                                               const uint8_t M_data_expected[32],
                                               cv_stage_result_t *result,
                                               cv_fault_flags_t *faults);

extern bool cv_verify_merkle_proof(const uint8_t batch_hash[32],
                                   const uint8_t (*proof)[32],
                                   uint32_t proof_len,
                                   uint32_t leaf_index,
                                   const uint8_t M_data_expected[32],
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
 * SHA-256 Tests
 *============================================================================*/

static int test_sha256_empty(void)
{
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    /* SHA-256 of empty string */
    uint8_t expected[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };

    cv_result_t rc = cv_sha256((const uint8_t *)"", 0, hash, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(cv_hash_equal(hash, expected));

    return 1;
}

static int test_sha256_abc(void)
{
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    /* SHA-256 of "abc" */
    uint8_t expected[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };

    cv_result_t rc = cv_sha256((const uint8_t *)"abc", 3, hash, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(cv_hash_equal(hash, expected));

    return 1;
}

static int test_sha256_determinism(void)
{
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};
    const char *data = "deterministic computing";

    cv_sha256((const uint8_t *)data, strlen(data), hash1, &faults);
    cv_sha256((const uint8_t *)data, strlen(data), hash2, &faults);

    ASSERT(cv_hash_equal(hash1, hash2));

    return 1;
}

/*============================================================================
 * Merkle Tree Tests
 *============================================================================*/

static int test_merkle_single_leaf(void)
{
    uint8_t leaf[32] = {0x01, 0x02, 0x03};
    uint8_t root[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_merkle_root(&leaf, 1, root, &faults);
    ASSERT(rc == CV_OK);

    /* Single leaf: root == leaf */
    ASSERT(cv_hash_equal(root, leaf));

    return 1;
}

static int test_merkle_two_leaves(void)
{
    uint8_t leaves[2][32];
    uint8_t root[32];
    uint8_t expected_root[32];
    uint8_t preimage[128];
    cv_fault_flags_t faults = {0};
    size_t tag_len;

    /* Create two distinct leaves */
    memset(leaves[0], 0xAA, 32);
    memset(leaves[1], 0xBB, 32);

    cv_result_t rc = cv_merkle_root(leaves, 2, root, &faults);
    ASSERT(rc == CV_OK);

    /* Expected: H(tag || left || right) */
    tag_len = strlen(CV_TAG_MERKLE);
    memcpy(preimage, CV_TAG_MERKLE, tag_len);
    memcpy(preimage + tag_len, leaves[0], 32);
    memcpy(preimage + tag_len + 32, leaves[1], 32);
    cv_sha256(preimage, tag_len + 64, expected_root, &faults);

    ASSERT(cv_hash_equal(root, expected_root));

    return 1;
}

static int test_merkle_four_leaves(void)
{
    uint8_t leaves[4][32];
    uint8_t root[32];
    cv_fault_flags_t faults = {0};
    int i;

    /* Create four distinct leaves */
    for (i = 0; i < 4; i++) {
        memset(leaves[i], (uint8_t)(i + 1), 32);
    }

    cv_result_t rc = cv_merkle_root(leaves, 4, root, &faults);
    ASSERT(rc == CV_OK);

    /* Root should be non-zero and deterministic */
    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(root, zero));

    /* Verify determinism */
    uint8_t root2[32];
    cv_merkle_root(leaves, 4, root2, &faults);
    ASSERT(cv_hash_equal(root, root2));

    return 1;
}

static int test_merkle_odd_leaves(void)
{
    uint8_t leaves[3][32];
    uint8_t root[32];
    cv_fault_flags_t faults = {0};
    int i;

    /* Three leaves - odd count triggers promotion */
    for (i = 0; i < 3; i++) {
        memset(leaves[i], (uint8_t)(i + 0x10), 32);
    }

    cv_result_t rc = cv_merkle_root(leaves, 3, root, &faults);
    ASSERT(rc == CV_OK);

    /* Should produce valid root */
    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(root, zero));

    return 1;
}

static int test_merkle_determinism(void)
{
    uint8_t leaves[8][32];
    uint8_t root1[32], root2[32];
    cv_fault_flags_t faults = {0};
    int i;

    /* Create 8 leaves */
    for (i = 0; i < 8; i++) {
        memset(leaves[i], (uint8_t)(i * 17), 32);
    }

    cv_merkle_root(leaves, 8, root1, &faults);
    cv_merkle_root(leaves, 8, root2, &faults);

    ASSERT(cv_hash_equal(root1, root2));

    return 1;
}

/*============================================================================
 * Batch Hash Tests
 *============================================================================*/

static int test_batch_hash_basic(void)
{
    uint8_t samples[64] = {0};
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_hash_batch(0, 0, 1, samples, 64, hash, &faults);
    ASSERT(rc == CV_OK);

    /* Hash should be non-zero */
    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(hash, zero));

    return 1;
}

static int test_batch_hash_determinism(void)
{
    uint8_t samples[128];
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};
    int i;

    /* Fill with pattern */
    for (i = 0; i < 128; i++) {
        samples[i] = (uint8_t)(i * 3);
    }

    cv_hash_batch(5, 10, 4, samples, 128, hash1, &faults);
    cv_hash_batch(5, 10, 4, samples, 128, hash2, &faults);

    ASSERT(cv_hash_equal(hash1, hash2));

    return 1;
}

static int test_batch_hash_different_epochs(void)
{
    uint8_t samples[64] = {0x42};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};

    cv_hash_batch(0, 0, 1, samples, 64, hash1, &faults);
    cv_hash_batch(1, 0, 1, samples, 64, hash2, &faults);

    /* Different epochs should produce different hashes */
    ASSERT(!cv_hash_equal(hash1, hash2));

    return 1;
}

/*============================================================================
 * Provenance Verification Tests
 *============================================================================*/

static int test_verify_data_valid(void)
{
    uint8_t batch_hashes[4][32];
    uint8_t M_data[32];
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};
    int i;

    /* Create batch hashes */
    for (i = 0; i < 4; i++) {
        memset(batch_hashes[i], (uint8_t)(i + 1), 32);
    }

    /* Compute expected Merkle root */
    cv_merkle_root(batch_hashes, 4, M_data, &faults);

    /* Verify */
    cv_result_t rc = cv_verify_data_from_hashes(batch_hashes, 4, M_data, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == true);
    ASSERT(result.evidence.hash.match == true);

    return 1;
}

static int test_verify_data_invalid(void)
{
    uint8_t batch_hashes[4][32];
    uint8_t M_data[32];
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};
    int i;

    /* Create batch hashes */
    for (i = 0; i < 4; i++) {
        memset(batch_hashes[i], (uint8_t)(i + 1), 32);
    }

    /* Use wrong expected root */
    memset(M_data, 0xFF, 32);

    /* Verify - should fail */
    cv_result_t rc = cv_verify_data_from_hashes(batch_hashes, 4, M_data, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == false);
    ASSERT(result.evidence.hash.match == false);

    return 1;
}

/*============================================================================
 * Hash Utility Tests
 *============================================================================*/

static int test_hash_equal_same(void)
{
    uint8_t a[32], b[32];
    memset(a, 0x42, 32);
    memset(b, 0x42, 32);

    ASSERT(cv_hash_equal(a, b) == true);

    return 1;
}

static int test_hash_equal_different(void)
{
    uint8_t a[32], b[32];
    memset(a, 0x42, 32);
    memset(b, 0x42, 32);
    b[15] = 0x43;  /* One byte different */

    ASSERT(cv_hash_equal(a, b) == false);

    return 1;
}

static int test_hash_copy(void)
{
    uint8_t src[32], dst[32];
    memset(src, 0xAB, 32);
    memset(dst, 0x00, 32);

    cv_hash_copy(dst, src);

    ASSERT(cv_hash_equal(dst, src));

    return 1;
}

static int test_hash_zero(void)
{
    uint8_t hash[32];
    uint8_t expected[32] = {0};
    memset(hash, 0xFF, 32);

    cv_hash_zero(hash);

    ASSERT(cv_hash_equal(hash, expected));

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_provenance ===\n\n");

    /* SHA-256 tests */
    printf("SHA-256:\n");
    RUN_TEST(test_sha256_empty);
    RUN_TEST(test_sha256_abc);
    RUN_TEST(test_sha256_determinism);

    /* Merkle tree tests */
    printf("\nMerkle Tree:\n");
    RUN_TEST(test_merkle_single_leaf);
    RUN_TEST(test_merkle_two_leaves);
    RUN_TEST(test_merkle_four_leaves);
    RUN_TEST(test_merkle_odd_leaves);
    RUN_TEST(test_merkle_determinism);

    /* Batch hash tests */
    printf("\nBatch Hash:\n");
    RUN_TEST(test_batch_hash_basic);
    RUN_TEST(test_batch_hash_determinism);
    RUN_TEST(test_batch_hash_different_epochs);

    /* Provenance verification tests */
    printf("\nProvenance Verification:\n");
    RUN_TEST(test_verify_data_valid);
    RUN_TEST(test_verify_data_invalid);

    /* Hash utility tests */
    printf("\nHash Utilities:\n");
    RUN_TEST(test_hash_equal_same);
    RUN_TEST(test_hash_equal_different);
    RUN_TEST(test_hash_copy);
    RUN_TEST(test_hash_zero);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
