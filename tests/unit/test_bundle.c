/**
 * @file test_bundle.c
 * @brief Unit tests for bundle attestation verification
 * @traceability CV-MATH-001 S6
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_types.h"
#include "cv_hash.h"
#include <stdio.h>
#include <string.h>

/* Bundle structures (must match bundle.c) */
typedef struct {
    char name[64];
    uint64_t offset;
    uint64_t size;
    uint8_t hash[32];
} cv_bundle_entry_t;

typedef struct {
    char version[16];
    char model_name[64];
    uint32_t entry_count;
    const cv_bundle_entry_t *entries;
    uint8_t quant_cert_hash[32];
} cv_bundle_manifest_t;

typedef struct {
    cv_bundle_manifest_t manifest;
    uint8_t manifest_hash[32];
    uint8_t attestation_root[32];
    uint64_t timestamp;
    uint32_t signer_count;
    const uint8_t (*signer_hashes)[32];
} cv_bundle_t;

typedef struct {
    bool manifest_hash_valid;
    bool attestation_root_valid;
    bool all_entries_valid;
    uint32_t first_invalid_entry;
    uint32_t entries_verified;
} cv_bundle_evidence_t;

/* External declarations */
extern cv_result_t cv_compute_manifest_hash(const cv_bundle_manifest_t *manifest,
                                             uint8_t hash_out[32],
                                             cv_fault_flags_t *faults);

extern cv_result_t cv_compute_signer_hash(const uint8_t (*signer_hashes)[32],
                                           uint32_t signer_count,
                                           uint8_t hash_out[32],
                                           cv_fault_flags_t *faults);

extern cv_result_t cv_compute_attestation_root(const uint8_t manifest_hash[32],
                                                uint64_t timestamp,
                                                const uint8_t signer_chain_hash[32],
                                                uint8_t root_out[32],
                                                cv_fault_flags_t *faults);

extern bool cv_verify_entry(const cv_bundle_entry_t *entry,
                            const uint8_t *bundle_bytes,
                            size_t bundle_size,
                            cv_fault_flags_t *faults);

extern cv_result_t cv_verify_bundle_hash(const cv_bundle_t *bundle,
                                          cv_stage_result_t *result,
                                          cv_fault_flags_t *faults);

extern cv_result_t cv_verify_bundle_full(const cv_bundle_t *bundle,
                                          const uint8_t *bundle_bytes,
                                          size_t bundle_size,
                                          cv_bundle_evidence_t *evidence,
                                          cv_fault_flags_t *faults);

extern bool cv_verify_bundle_quant_binding(const cv_bundle_t *bundle,
                                            const uint8_t expected_quant_cert_hash[32]);

extern const cv_bundle_entry_t *cv_find_entry(const cv_bundle_manifest_t *manifest,
                                               const char *name);

extern uint64_t cv_bundle_total_size(const cv_bundle_manifest_t *manifest);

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
 * Test data
 *============================================================================*/

static cv_bundle_entry_t test_entries[2];
static uint8_t test_bundle_bytes[256];

static void setup_test_bundle(cv_bundle_t *bundle, cv_fault_flags_t *faults)
{
    uint8_t signer_hash[32];

    /* Setup manifest */
    strcpy(bundle->manifest.version, "1.0.0");
    strcpy(bundle->manifest.model_name, "test_model");
    bundle->manifest.entry_count = 2;
    bundle->manifest.entries = test_entries;
    memset(bundle->manifest.quant_cert_hash, 0x55, 32);

    /* Setup entries */
    strcpy(test_entries[0].name, "weights.bin");
    test_entries[0].offset = 0;
    test_entries[0].size = 100;
    
    strcpy(test_entries[1].name, "config.json");
    test_entries[1].offset = 100;
    test_entries[1].size = 50;

    /* Setup bundle bytes and compute entry hashes */
    memset(test_bundle_bytes, 0xAA, 100);      /* weights.bin content */
    memset(test_bundle_bytes + 100, 0xBB, 50); /* config.json content */
    
    cv_sha256(test_bundle_bytes, 100, test_entries[0].hash, faults);
    cv_sha256(test_bundle_bytes + 100, 50, test_entries[1].hash, faults);

    /* Compute manifest hash */
    cv_compute_manifest_hash(&bundle->manifest, bundle->manifest_hash, faults);

    /* Setup attestation */
    bundle->timestamp = 1705680000;  /* Some timestamp */
    bundle->signer_count = 0;
    bundle->signer_hashes = NULL;

    /* Compute attestation root */
    cv_hash_zero(signer_hash);
    cv_compute_attestation_root(bundle->manifest_hash, bundle->timestamp,
                                 signer_hash, bundle->attestation_root, faults);
}

/*============================================================================
 * Manifest Hash Tests
 *============================================================================*/

static int test_manifest_hash_basic(void)
{
    cv_bundle_manifest_t manifest = {0};
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    strcpy(manifest.version, "1.0.0");
    strcpy(manifest.model_name, "test");
    manifest.entry_count = 0;
    manifest.entries = NULL;
    memset(manifest.quant_cert_hash, 0x11, 32);

    cv_result_t rc = cv_compute_manifest_hash(&manifest, hash, &faults);
    ASSERT(rc == CV_OK);

    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(hash, zero));

    return 1;
}

static int test_manifest_hash_determinism(void)
{
    cv_bundle_manifest_t manifest = {0};
    uint8_t hash1[32], hash2[32];
    cv_fault_flags_t faults = {0};

    strcpy(manifest.version, "2.0.0");
    strcpy(manifest.model_name, "model");
    manifest.entry_count = 0;
    memset(manifest.quant_cert_hash, 0x22, 32);

    cv_compute_manifest_hash(&manifest, hash1, &faults);
    cv_compute_manifest_hash(&manifest, hash2, &faults);

    ASSERT(cv_hash_equal(hash1, hash2));

    return 1;
}

static int test_manifest_hash_with_entries(void)
{
    cv_bundle_manifest_t manifest = {0};
    cv_bundle_entry_t entries[1];
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    strcpy(manifest.version, "1.0.0");
    strcpy(manifest.model_name, "test");
    manifest.entry_count = 1;
    manifest.entries = entries;
    memset(manifest.quant_cert_hash, 0x33, 32);

    strcpy(entries[0].name, "data.bin");
    entries[0].offset = 0;
    entries[0].size = 1000;
    memset(entries[0].hash, 0x44, 32);

    cv_result_t rc = cv_compute_manifest_hash(&manifest, hash, &faults);
    ASSERT(rc == CV_OK);

    return 1;
}

/*============================================================================
 * Attestation Root Tests
 *============================================================================*/

static int test_attestation_root_basic(void)
{
    uint8_t manifest_hash[32], signer_hash[32], root[32];
    cv_fault_flags_t faults = {0};

    memset(manifest_hash, 0x11, 32);
    memset(signer_hash, 0x00, 32);

    cv_result_t rc = cv_compute_attestation_root(manifest_hash, 12345,
                                                  signer_hash, root, &faults);
    ASSERT(rc == CV_OK);

    uint8_t zero[32] = {0};
    ASSERT(!cv_hash_equal(root, zero));

    return 1;
}

static int test_attestation_root_determinism(void)
{
    uint8_t manifest_hash[32], signer_hash[32];
    uint8_t root1[32], root2[32];
    cv_fault_flags_t faults = {0};

    memset(manifest_hash, 0x22, 32);
    memset(signer_hash, 0x33, 32);

    cv_compute_attestation_root(manifest_hash, 67890, signer_hash, root1, &faults);
    cv_compute_attestation_root(manifest_hash, 67890, signer_hash, root2, &faults);

    ASSERT(cv_hash_equal(root1, root2));

    return 1;
}

static int test_attestation_root_timestamp_sensitive(void)
{
    uint8_t manifest_hash[32], signer_hash[32];
    uint8_t root1[32], root2[32];
    cv_fault_flags_t faults = {0};

    memset(manifest_hash, 0x44, 32);
    memset(signer_hash, 0x00, 32);

    cv_compute_attestation_root(manifest_hash, 1000, signer_hash, root1, &faults);
    cv_compute_attestation_root(manifest_hash, 2000, signer_hash, root2, &faults);

    ASSERT(!cv_hash_equal(root1, root2));

    return 1;
}

/*============================================================================
 * Entry Verification Tests
 *============================================================================*/

static int test_entry_verify_valid(void)
{
    cv_bundle_entry_t entry;
    uint8_t content[100];
    cv_fault_flags_t faults = {0};

    memset(content, 0xAB, 100);
    entry.offset = 0;
    entry.size = 100;
    cv_sha256(content, 100, entry.hash, &faults);

    ASSERT(cv_verify_entry(&entry, content, 100, &faults) == true);

    return 1;
}

static int test_entry_verify_invalid_hash(void)
{
    cv_bundle_entry_t entry;
    uint8_t content[100];
    cv_fault_flags_t faults = {0};

    memset(content, 0xCD, 100);
    entry.offset = 0;
    entry.size = 100;
    memset(entry.hash, 0xFF, 32);  /* Wrong hash */

    ASSERT(cv_verify_entry(&entry, content, 100, &faults) == false);

    return 1;
}

static int test_entry_verify_bounds_check(void)
{
    cv_bundle_entry_t entry;
    uint8_t content[50] = {0};  /* Initialize to avoid warning */
    cv_fault_flags_t faults = {0};

    entry.offset = 0;
    entry.size = 100;  /* Exceeds buffer size */
    memset(entry.hash, 0x00, 32);

    ASSERT(cv_verify_entry(&entry, content, 50, &faults) == false);

    return 1;
}

/*============================================================================
 * Full Bundle Verification Tests
 *============================================================================*/

static int test_bundle_verify_valid(void)
{
    cv_bundle_t bundle = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);

    cv_result_t rc = cv_verify_bundle_hash(&bundle, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == true);

    return 1;
}

static int test_bundle_verify_invalid_manifest(void)
{
    cv_bundle_t bundle = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);
    memset(bundle.manifest_hash, 0xFF, 32);  /* Corrupt manifest hash */

    cv_result_t rc = cv_verify_bundle_hash(&bundle, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == false);

    return 1;
}

static int test_bundle_verify_invalid_root(void)
{
    cv_bundle_t bundle = {0};
    cv_stage_result_t result;
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);
    memset(bundle.attestation_root, 0xEE, 32);  /* Corrupt attestation root */

    cv_result_t rc = cv_verify_bundle_hash(&bundle, &result, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(result.valid == false);

    return 1;
}

/*============================================================================
 * Full Verification with Content Tests
 *============================================================================*/

static int test_bundle_full_valid(void)
{
    cv_bundle_t bundle = {0};
    cv_bundle_evidence_t evidence;
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);

    cv_result_t rc = cv_verify_bundle_full(&bundle, test_bundle_bytes, 150,
                                            &evidence, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(evidence.manifest_hash_valid == true);
    ASSERT(evidence.attestation_root_valid == true);
    ASSERT(evidence.all_entries_valid == true);
    ASSERT(evidence.entries_verified == 2);

    return 1;
}

static int test_bundle_full_invalid_entry(void)
{
    cv_bundle_t bundle = {0};
    cv_bundle_evidence_t evidence;
    cv_fault_flags_t faults = {0};
    uint8_t corrupted_bytes[256];

    setup_test_bundle(&bundle, &faults);

    /* Corrupt the content */
    memcpy(corrupted_bytes, test_bundle_bytes, 150);
    corrupted_bytes[50] = 0xFF;  /* Corrupt weights.bin */

    cv_result_t rc = cv_verify_bundle_full(&bundle, corrupted_bytes, 150,
                                            &evidence, &faults);
    ASSERT(rc == CV_OK);
    ASSERT(evidence.all_entries_valid == false);
    ASSERT(evidence.first_invalid_entry == 0);

    return 1;
}

/*============================================================================
 * Binding Tests
 *============================================================================*/

static int test_quant_binding_valid(void)
{
    cv_bundle_t bundle = {0};
    uint8_t expected[32];
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);
    memcpy(expected, bundle.manifest.quant_cert_hash, 32);

    ASSERT(cv_verify_bundle_quant_binding(&bundle, expected) == true);

    return 1;
}

static int test_quant_binding_invalid(void)
{
    cv_bundle_t bundle = {0};
    uint8_t expected[32];
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);
    memset(expected, 0xFF, 32);

    ASSERT(cv_verify_bundle_quant_binding(&bundle, expected) == false);

    return 1;
}

/*============================================================================
 * Helper Tests
 *============================================================================*/

static int test_find_entry_found(void)
{
    cv_bundle_t bundle = {0};
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);

    const cv_bundle_entry_t *entry = cv_find_entry(&bundle.manifest, "weights.bin");
    ASSERT(entry != NULL);
    ASSERT(entry->size == 100);

    return 1;
}

static int test_find_entry_not_found(void)
{
    cv_bundle_t bundle = {0};
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);

    const cv_bundle_entry_t *entry = cv_find_entry(&bundle.manifest, "nonexistent.bin");
    ASSERT(entry == NULL);

    return 1;
}

static int test_bundle_total_size(void)
{
    cv_bundle_t bundle = {0};
    cv_fault_flags_t faults = {0};

    setup_test_bundle(&bundle, &faults);

    uint64_t total = cv_bundle_total_size(&bundle.manifest);
    ASSERT(total == 150);  /* 100 + 50 */

    return 1;
}

/*============================================================================
 * Error Handling Tests
 *============================================================================*/

static int test_manifest_hash_null(void)
{
    uint8_t hash[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_compute_manifest_hash(NULL, hash, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

static int test_attestation_root_null(void)
{
    uint8_t hash[32] = {0};  /* Initialize to avoid warning */
    uint8_t root[32];
    cv_fault_flags_t faults = {0};

    cv_result_t rc = cv_compute_attestation_root(NULL, 0, hash, root, &faults);
    ASSERT(rc == CV_ERR_NULL);

    return 1;
}

/*============================================================================
 * Main
 *============================================================================*/

int main(void)
{
    printf("\n=== test_bundle ===\n\n");

    printf("Manifest Hash:\n");
    RUN_TEST(test_manifest_hash_basic);
    RUN_TEST(test_manifest_hash_determinism);
    RUN_TEST(test_manifest_hash_with_entries);

    printf("\nAttestation Root:\n");
    RUN_TEST(test_attestation_root_basic);
    RUN_TEST(test_attestation_root_determinism);
    RUN_TEST(test_attestation_root_timestamp_sensitive);

    printf("\nEntry Verification:\n");
    RUN_TEST(test_entry_verify_valid);
    RUN_TEST(test_entry_verify_invalid_hash);
    RUN_TEST(test_entry_verify_bounds_check);

    printf("\nBundle Verification:\n");
    RUN_TEST(test_bundle_verify_valid);
    RUN_TEST(test_bundle_verify_invalid_manifest);
    RUN_TEST(test_bundle_verify_invalid_root);

    printf("\nFull Verification:\n");
    RUN_TEST(test_bundle_full_valid);
    RUN_TEST(test_bundle_full_invalid_entry);

    printf("\nBindings:\n");
    RUN_TEST(test_quant_binding_valid);
    RUN_TEST(test_quant_binding_invalid);

    printf("\nHelpers:\n");
    RUN_TEST(test_find_entry_found);
    RUN_TEST(test_find_entry_not_found);
    RUN_TEST(test_bundle_total_size);

    printf("\nError Handling:\n");
    RUN_TEST(test_manifest_hash_null);
    RUN_TEST(test_attestation_root_null);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
