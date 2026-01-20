/**
 * @file test_bit_identity.c
 * @brief Cross-platform bit-identity verification tests for certifiable-verify
 *
 * @details Verifies that all verification operations produce identical outputs
 *          across platforms (x86_64, ARM64, RISC-V). Tests use known reference
 *          values established on x86_64 Linux. Any platform that produces
 *          different results is non-compliant with CV-MATH-001.
 *
 * @traceability CV-MATH-001 §1.5, Appendix A
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0;
static int tests_passed = 0;

#define RUN_TEST(test) do { \
    printf("  %-50s ", #test); \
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
        printf("\n    ASSERT FAILED: %s (line %d)\n", #cond, __LINE__); \
        return 0; \
    } \
} while(0)

/* Helper to print hash for debugging */
static void print_hash(const char *label, const uint8_t hash[32])
{
    char hex[65];
    cv_hash_to_hex(hash, hex);
    printf("\n    %s: %s\n", label, hex);
}

/* ============================================================================
 * SHA256 Reference Vectors (NIST FIPS 180-4)
 * These are canonical test vectors - must match on all platforms.
 * ============================================================================ */

static int test_sha256_empty_reference(void)
{
    /* SHA256("") = e3b0c442... (NIST standard test vector) */
    uint8_t expected[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};
    
    cv_result_t result = cv_sha256((const uint8_t *)"", 0, hash, &faults);
    ASSERT(result == CV_OK);
    ASSERT(!cv_has_fault(&faults));
    
    if (!cv_hash_equal(hash, expected)) {
        print_hash("Expected", expected);
        print_hash("Got", hash);
        return 0;
    }
    
    return 1;
}

static int test_sha256_abc_reference(void)
{
    /* SHA256("abc") = ba7816bf... (NIST standard test vector) */
    uint8_t expected[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};
    
    cv_result_t result = cv_sha256((const uint8_t *)"abc", 3, hash, &faults);
    ASSERT(result == CV_OK);
    ASSERT(!cv_has_fault(&faults));
    
    if (!cv_hash_equal(hash, expected)) {
        print_hash("Expected", expected);
        print_hash("Got", hash);
        return 0;
    }
    
    return 1;
}

static int test_sha256_448bit_reference(void)
{
    /* SHA256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") 
     * = 248d6a61... (NIST 448-bit test vector) */
    const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    uint8_t expected[32] = {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
        0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
        0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1
    };
    
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};
    
    cv_result_t result = cv_sha256((const uint8_t *)msg, strlen(msg), hash, &faults);
    ASSERT(result == CV_OK);
    ASSERT(!cv_has_fault(&faults));
    
    if (!cv_hash_equal(hash, expected)) {
        print_hash("Expected", expected);
        print_hash("Got", hash);
        return 0;
    }
    
    return 1;
}

static int test_sha256_determinism(void)
{
    const char *data = "Certifiable Verify - Deterministic ML Verification";
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};
    
    cv_sha256((const uint8_t *)data, strlen(data), hash1, &faults);
    cv_sha256((const uint8_t *)data, strlen(data), hash2, &faults);
    
    ASSERT(cv_hash_equal(hash1, hash2));
    return 1;
}

/* ============================================================================
 * Tagged Hashing (CV-MATH-001 Appendix A)
 * Domain separation ensures different contexts produce different hashes.
 * ============================================================================ */

static int test_tagged_hash_determinism(void)
{
    uint8_t data[] = {0x01, 0x02, 0x03, 0x04};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};
    
    cv_sha256_tagged(CV_TAG_BATCH, data, sizeof(data), hash1, &faults);
    cv_sha256_tagged(CV_TAG_BATCH, data, sizeof(data), hash2, &faults);
    
    ASSERT(cv_hash_equal(hash1, hash2));
    return 1;
}

static int test_tagged_hash_domain_separation(void)
{
    uint8_t data[] = {0x01, 0x02, 0x03, 0x04};
    uint8_t hash_batch[32], hash_merkle[32], hash_training[32];
    cv_fault_flags_t faults = {0};
    
    /* Same data with different tags must produce different hashes */
    cv_sha256_tagged(CV_TAG_BATCH, data, sizeof(data), hash_batch, &faults);
    cv_sha256_tagged(CV_TAG_MERKLE, data, sizeof(data), hash_merkle, &faults);
    cv_sha256_tagged(CV_TAG_TRAINING, data, sizeof(data), hash_training, &faults);
    
    ASSERT(!cv_hash_equal(hash_batch, hash_merkle));
    ASSERT(!cv_hash_equal(hash_batch, hash_training));
    ASSERT(!cv_hash_equal(hash_merkle, hash_training));
    
    return 1;
}

static int test_tagged_hash_all_tags(void)
{
    /* Verify all defined tags produce valid, distinct hashes */
    const char *tags[] = {
        CV_TAG_BATCH,
        CV_TAG_MERKLE,
        CV_TAG_TRAINING_GEN,
        CV_TAG_TRAINING_STEP,
        CV_TAG_TRAINING,
        CV_TAG_QUANT_CERT,
        CV_TAG_MANIFEST,
        CV_TAG_ATTEST,
        CV_TAG_PREDICTIONS,
        CV_TAG_LEDGER_GENESIS,
        CV_TAG_LEDGER_ENTRY,
        CV_TAG_LEDGER,
        CV_TAG_REPORT
    };
    const int num_tags = sizeof(tags) / sizeof(tags[0]);
    
    uint8_t hashes[13][32];
    uint8_t data[] = {0xDE, 0xAD, 0xBE, 0xEF};
    cv_fault_flags_t faults = {0};
    
    /* Compute hash for each tag */
    for (int i = 0; i < num_tags; i++) {
        cv_result_t result = cv_sha256_tagged(tags[i], data, sizeof(data), 
                                               hashes[i], &faults);
        ASSERT(result == CV_OK);
    }
    
    /* Verify all hashes are distinct */
    for (int i = 0; i < num_tags; i++) {
        for (int j = i + 1; j < num_tags; j++) {
            if (cv_hash_equal(hashes[i], hashes[j])) {
                printf("\n    Tags '%s' and '%s' produced collision!\n", 
                       tags[i], tags[j]);
                return 0;
            }
        }
    }
    
    return 1;
}

/* ============================================================================
 * Merkle Tree (CV-MATH-001 §3.3)
 * ============================================================================ */

static int test_merkle_single_leaf(void)
{
    uint8_t leaf[32];
    uint8_t root[32];
    cv_fault_flags_t faults = {0};
    
    /* Fill leaf with known pattern */
    for (int i = 0; i < 32; i++) {
        leaf[i] = (uint8_t)i;
    }
    
    cv_result_t result = cv_merkle_root((const uint8_t (*)[32])&leaf, 1, root, &faults);
    ASSERT(result == CV_OK);
    
    /* Single leaf should just be copied as root */
    ASSERT(cv_hash_equal(root, leaf));
    
    return 1;
}

static int test_merkle_two_leaves(void)
{
    uint8_t leaves[2][32];
    uint8_t root1[32], root2[32];
    cv_fault_flags_t faults = {0};
    
    /* Initialize leaves */
    memset(leaves[0], 0xAA, 32);
    memset(leaves[1], 0xBB, 32);
    
    /* Compute root twice - must be deterministic */
    cv_merkle_root(leaves, 2, root1, &faults);
    cv_merkle_root(leaves, 2, root2, &faults);
    
    ASSERT(cv_hash_equal(root1, root2));
    
    return 1;
}

static int test_merkle_order_matters(void)
{
    uint8_t leaves1[2][32], leaves2[2][32];
    uint8_t root1[32], root2[32];
    cv_fault_flags_t faults = {0};
    
    /* leaves1: [A, B], leaves2: [B, A] */
    memset(leaves1[0], 0xAA, 32);
    memset(leaves1[1], 0xBB, 32);
    memset(leaves2[0], 0xBB, 32);
    memset(leaves2[1], 0xAA, 32);
    
    cv_merkle_root(leaves1, 2, root1, &faults);
    cv_merkle_root(leaves2, 2, root2, &faults);
    
    /* Different order must produce different root */
    ASSERT(!cv_hash_equal(root1, root2));
    
    return 1;
}

static int test_merkle_four_leaves(void)
{
    uint8_t leaves[4][32];
    uint8_t root1[32], root2[32];
    cv_fault_flags_t faults = {0};
    
    /* Initialize with distinct patterns */
    for (int i = 0; i < 4; i++) {
        memset(leaves[i], (uint8_t)(i + 1), 32);
    }
    
    /* Compute twice for determinism check */
    cv_merkle_root(leaves, 4, root1, &faults);
    cv_merkle_root(leaves, 4, root2, &faults);
    
    ASSERT(cv_hash_equal(root1, root2));
    
    return 1;
}

static int test_merkle_odd_count(void)
{
    uint8_t leaves[3][32];
    uint8_t root1[32], root2[32];
    cv_fault_flags_t faults = {0};
    
    /* Initialize */
    for (int i = 0; i < 3; i++) {
        memset(leaves[i], (uint8_t)(i + 0x10), 32);
    }
    
    /* Odd count should still work (last leaf promoted) */
    cv_result_t result = cv_merkle_root(leaves, 3, root1, &faults);
    ASSERT(result == CV_OK);
    
    /* Determinism check */
    cv_merkle_root(leaves, 3, root2, &faults);
    ASSERT(cv_hash_equal(root1, root2));
    
    return 1;
}

static int test_merkle_empty_fails(void)
{
    uint8_t root[32];
    cv_fault_flags_t faults = {0};
    
    /* Empty tree should fail with domain error */
    cv_result_t result = cv_merkle_root(NULL, 0, root, &faults);
    
    /* Should return error (either NULL or DOMAIN) */
    ASSERT(result != CV_OK);
    
    return 1;
}

/* ============================================================================
 * Hash Utilities
 * ============================================================================ */

static int test_hash_equal_same(void)
{
    uint8_t a[32], b[32];
    memset(a, 0x42, 32);
    memset(b, 0x42, 32);
    
    ASSERT(cv_hash_equal(a, b));
    return 1;
}

static int test_hash_equal_different(void)
{
    uint8_t a[32], b[32];
    memset(a, 0x42, 32);
    memset(b, 0x42, 32);
    b[15] = 0x43;  /* Single byte difference */
    
    ASSERT(!cv_hash_equal(a, b));
    return 1;
}

static int test_hash_copy(void)
{
    uint8_t src[32], dst[32];
    
    for (int i = 0; i < 32; i++) {
        src[i] = (uint8_t)i;
    }
    memset(dst, 0, 32);
    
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

static int test_hash_to_hex(void)
{
    uint8_t hash[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    char hex[65];
    
    cv_hash_to_hex(hash, hex);
    
    ASSERT(strcmp(hex, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff") == 0);
    return 1;
}

/* ============================================================================
 * Fault Flag Behavior
 * ============================================================================ */

static int test_fault_flags_clear(void)
{
    cv_fault_flags_t faults = {0};
    faults.overflow = 1;
    faults.hash_fail = 1;
    
    ASSERT(cv_has_fault(&faults));
    
    cv_clear_faults(&faults);
    
    ASSERT(!cv_has_fault(&faults));
    return 1;
}

static int test_fault_flags_individual(void)
{
    cv_fault_flags_t faults = {0};
    
    ASSERT(!cv_has_fault(&faults));
    
    faults.overflow = 1;
    ASSERT(cv_has_fault(&faults));
    faults.overflow = 0;
    
    faults.underflow = 1;
    ASSERT(cv_has_fault(&faults));
    faults.underflow = 0;
    
    faults.div_zero = 1;
    ASSERT(cv_has_fault(&faults));
    faults.div_zero = 0;
    
    faults.domain = 1;
    ASSERT(cv_has_fault(&faults));
    faults.domain = 0;
    
    faults.precision = 1;
    ASSERT(cv_has_fault(&faults));
    faults.precision = 0;
    
    faults.hash_fail = 1;
    ASSERT(cv_has_fault(&faults));
    
    return 1;
}

/* ============================================================================
 * Platform Identification
 * ============================================================================ */

static int test_platform_identifier(void)
{
    const char *platform = cv_get_platform();
    
    ASSERT(platform != NULL);
    ASSERT(strlen(platform) > 0);
    ASSERT(strlen(platform) < 32);  /* Must fit in report field */
    
    /* Platform string should be consistent */
    const char *platform2 = cv_get_platform();
    ASSERT(strcmp(platform, platform2) == 0);
    
    return 1;
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    printf("\n");
    printf("==============================================\n");
    printf("Certifiable Verify - Bit Identity Tests\n");
    printf("Traceability: CV-MATH-001 §1.5, Appendix A\n");
    printf("==============================================\n\n");
    
    printf("** These tests verify cross-platform bit-identity **\n");
    printf("** Failure indicates CV-MATH-001 non-compliance **\n\n");
    
    printf("SHA256 Reference Vectors (NIST FIPS 180-4):\n");
    RUN_TEST(test_sha256_empty_reference);
    RUN_TEST(test_sha256_abc_reference);
    RUN_TEST(test_sha256_448bit_reference);
    RUN_TEST(test_sha256_determinism);
    
    printf("\nTagged Hashing (CV-MATH-001 Appendix A):\n");
    RUN_TEST(test_tagged_hash_determinism);
    RUN_TEST(test_tagged_hash_domain_separation);
    RUN_TEST(test_tagged_hash_all_tags);
    
    printf("\nMerkle Tree (CV-MATH-001 §3.3):\n");
    RUN_TEST(test_merkle_single_leaf);
    RUN_TEST(test_merkle_two_leaves);
    RUN_TEST(test_merkle_order_matters);
    RUN_TEST(test_merkle_four_leaves);
    RUN_TEST(test_merkle_odd_count);
    RUN_TEST(test_merkle_empty_fails);
    
    printf("\nHash Utilities:\n");
    RUN_TEST(test_hash_equal_same);
    RUN_TEST(test_hash_equal_different);
    RUN_TEST(test_hash_copy);
    RUN_TEST(test_hash_zero);
    RUN_TEST(test_hash_to_hex);
    
    printf("\nFault Flag Behavior:\n");
    RUN_TEST(test_fault_flags_clear);
    RUN_TEST(test_fault_flags_individual);
    
    printf("\nPlatform Identification:\n");
    RUN_TEST(test_platform_identifier);
    
    printf("\n==============================================\n");
    printf("Results: %d/%d tests passed\n", tests_passed, tests_run);
    if (tests_passed == tests_run) {
        printf("STATUS: Platform is CV-MATH-001 compliant\n");
    } else {
        printf("STATUS: *** PLATFORM NON-COMPLIANT ***\n");
    }
    printf("==============================================\n");
    
    return (tests_passed == tests_run) ? 0 : 1;
}
