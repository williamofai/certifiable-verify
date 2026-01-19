/**
 * @file bundle.c
 * @brief Bundle attestation verification implementation
 * @traceability CV-MATH-001 S6
 *
 * Verifies that the deployment bundle is internally consistent
 * and correctly attested.
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include "cv_serialize.h"
#include <string.h>

/*============================================================================
 * Bundle Entry Structure
 * @traceability CV-MATH-001 S6.2
 *============================================================================*/

typedef struct {
    char name[64];
    uint64_t offset;
    uint64_t size;
    uint8_t hash[32];
} cv_bundle_entry_t;

/*============================================================================
 * Bundle Manifest Structure
 * @traceability CV-MATH-001 S6.2
 *============================================================================*/

typedef struct {
    char version[16];
    char model_name[64];
    uint32_t entry_count;
    const cv_bundle_entry_t *entries;
    uint8_t quant_cert_hash[32];        /**< Binding to quant certificate */
} cv_bundle_manifest_t;

/*============================================================================
 * Bundle Structure
 * @traceability CV-MATH-001 S6.2
 *============================================================================*/

typedef struct {
    cv_bundle_manifest_t manifest;
    uint8_t manifest_hash[32];          /**< H(JCS(manifest)) */
    uint8_t attestation_root[32];       /**< R */
    uint64_t timestamp;
    uint32_t signer_count;
    const uint8_t (*signer_hashes)[32]; /**< Optional certificate chain hashes */
} cv_bundle_t;

/*============================================================================
 * Manifest Hash (Simplified - without full JCS)
 * @traceability CV-MATH-001 S6.3
 *
 * For verification, we compute:
 * H_M = H("CD:MANIFEST:v1" || version || model_name || entry_count ||
 *         entries[0..n-1] || quant_cert_hash)
 *============================================================================*/

cv_result_t cv_compute_manifest_hash(const cv_bundle_manifest_t *manifest,
                                      uint8_t hash_out[32],
                                      cv_fault_flags_t *faults)
{
    uint8_t preimage[8192];
    cv_buffer_t buf;
    uint32_t i;

    if (!manifest || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    if (manifest->entry_count > 0 && !manifest->entries) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_MANIFEST);
    cv_buffer_append_str(&buf, manifest->version);
    cv_buffer_append_str(&buf, manifest->model_name);
    cv_buffer_append_u32(&buf, manifest->entry_count);

    /* Append each entry */
    for (i = 0; i < manifest->entry_count; i++) {
        const cv_bundle_entry_t *entry = &manifest->entries[i];
        cv_buffer_append_str(&buf, entry->name);
        cv_buffer_append_u64(&buf, entry->offset);
        cv_buffer_append_u64(&buf, entry->size);
        cv_buffer_append_hash(&buf, entry->hash);
    }

    cv_buffer_append_hash(&buf, manifest->quant_cert_hash);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

/*============================================================================
 * Signer Chain Hash
 *============================================================================*/

cv_result_t cv_compute_signer_hash(const uint8_t (*signer_hashes)[32],
                                    uint32_t signer_count,
                                    uint8_t hash_out[32],
                                    cv_fault_flags_t *faults)
{
    uint8_t preimage[2048];
    cv_buffer_t buf;
    uint32_t i;

    if (!hash_out || !faults) {
        return CV_ERR_NULL;
    }

    /* No signers = zero hash */
    if (signer_count == 0 || !signer_hashes) {
        cv_hash_zero(hash_out);
        return CV_OK;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    for (i = 0; i < signer_count; i++) {
        cv_buffer_append_hash(&buf, signer_hashes[i]);
    }

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, hash_out, faults);
}

/*============================================================================
 * Attestation Root
 * @traceability CV-MATH-001 S6.4
 *
 * R = H("CD:ATTEST:v1" || H_M || timestamp || signer_chain_hash)
 *============================================================================*/

cv_result_t cv_compute_attestation_root(const uint8_t manifest_hash[32],
                                         uint64_t timestamp,
                                         const uint8_t signer_chain_hash[32],
                                         uint8_t root_out[32],
                                         cv_fault_flags_t *faults)
{
    uint8_t preimage[128];
    cv_buffer_t buf;

    if (!manifest_hash || !signer_chain_hash || !root_out || !faults) {
        return CV_ERR_NULL;
    }

    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_ATTEST);
    cv_buffer_append_hash(&buf, manifest_hash);
    cv_buffer_append_u64(&buf, timestamp);
    cv_buffer_append_hash(&buf, signer_chain_hash);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, root_out, faults);
}

/*============================================================================
 * Entry Verification
 * @traceability CV-MATH-001 S6.5
 *
 * VALID_ENTRY(entry, bundle_bytes):
 *     content = bundle_bytes[entry.offset : entry.offset + entry.size]
 *     H_computed = H(content)
 *     return H_computed == entry.hash
 *============================================================================*/

bool cv_verify_entry(const cv_bundle_entry_t *entry,
                     const uint8_t *bundle_bytes,
                     size_t bundle_size,
                     cv_fault_flags_t *faults)
{
    uint8_t H_computed[32];
    cv_result_t rc;

    if (!entry || !bundle_bytes || !faults) {
        return false;
    }

    /* Check bounds */
    if (entry->offset + entry->size > bundle_size) {
        faults->domain = 1;
        return false;
    }

    /* Compute content hash */
    rc = cv_sha256(bundle_bytes + entry->offset, (size_t)entry->size, 
                   H_computed, faults);
    if (rc != CV_OK) {
        return false;
    }

    return cv_hash_equal(H_computed, entry->hash);
}

/*============================================================================
 * Bundle Verification (Hash-Only Mode)
 * @traceability CV-MATH-001 S6.6, S6.7
 *============================================================================*/

cv_result_t cv_verify_bundle_hash(const cv_bundle_t *bundle,
                                   cv_stage_result_t *result,
                                   cv_fault_flags_t *faults)
{
    uint8_t H_M_computed[32];
    uint8_t signer_hash[32];
    uint8_t R_computed[32];
    cv_result_t rc;

    if (!bundle || !result || !faults) {
        return CV_ERR_NULL;
    }

    /* Initialize result */
    result->stage = CV_STAGE_DEPLOY;
    result->valid = false;
    result->evidence.hash.type = CV_EVIDENCE_HASH;
    cv_hash_copy(result->evidence.hash.expected, bundle->attestation_root);
    cv_hash_zero(result->evidence.hash.computed);
    result->evidence.hash.match = false;

    /* Verify manifest hash */
    rc = cv_compute_manifest_hash(&bundle->manifest, H_M_computed, faults);
    if (rc != CV_OK) {
        return rc;
    }

    if (!cv_hash_equal(H_M_computed, bundle->manifest_hash)) {
        /* Manifest hash mismatch */
        cv_hash_copy(result->evidence.hash.computed, H_M_computed);
        return CV_OK;  /* Verification complete, but failed */
    }

    /* Compute signer chain hash */
    rc = cv_compute_signer_hash(bundle->signer_hashes, bundle->signer_count,
                                 signer_hash, faults);
    if (rc != CV_OK) {
        return rc;
    }

    /* Verify attestation root */
    rc = cv_compute_attestation_root(H_M_computed, bundle->timestamp,
                                      signer_hash, R_computed, faults);
    if (rc != CV_OK) {
        return rc;
    }

    cv_hash_copy(result->evidence.hash.computed, R_computed);
    result->evidence.hash.match = cv_hash_equal(R_computed, bundle->attestation_root);
    result->valid = result->evidence.hash.match;

    return CV_OK;
}

/*============================================================================
 * Full Bundle Verification (with content)
 *============================================================================*/

typedef struct {
    bool manifest_hash_valid;
    bool attestation_root_valid;
    bool all_entries_valid;
    uint32_t first_invalid_entry;
    uint32_t entries_verified;
} cv_bundle_evidence_t;

cv_result_t cv_verify_bundle_full(const cv_bundle_t *bundle,
                                   const uint8_t *bundle_bytes,
                                   size_t bundle_size,
                                   cv_bundle_evidence_t *evidence,
                                   cv_fault_flags_t *faults)
{
    uint8_t H_M_computed[32];
    uint8_t signer_hash[32];
    uint8_t R_computed[32];
    cv_result_t rc;
    uint32_t i;

    if (!bundle || !evidence || !faults) {
        return CV_ERR_NULL;
    }

    /* Initialize evidence */
    evidence->manifest_hash_valid = false;
    evidence->attestation_root_valid = false;
    evidence->all_entries_valid = true;
    evidence->first_invalid_entry = bundle->manifest.entry_count;
    evidence->entries_verified = 0;

    /* Verify manifest hash */
    rc = cv_compute_manifest_hash(&bundle->manifest, H_M_computed, faults);
    if (rc != CV_OK) {
        return rc;
    }
    evidence->manifest_hash_valid = cv_hash_equal(H_M_computed, bundle->manifest_hash);

    /* Verify each entry (if bundle_bytes provided) */
    if (bundle_bytes && bundle->manifest.entries) {
        for (i = 0; i < bundle->manifest.entry_count; i++) {
            if (!cv_verify_entry(&bundle->manifest.entries[i], 
                                  bundle_bytes, bundle_size, faults)) {
                if (evidence->first_invalid_entry == bundle->manifest.entry_count) {
                    evidence->first_invalid_entry = i;
                }
                evidence->all_entries_valid = false;
            }
            evidence->entries_verified = i + 1;
        }
    }

    /* Compute and verify attestation root */
    rc = cv_compute_signer_hash(bundle->signer_hashes, bundle->signer_count,
                                 signer_hash, faults);
    if (rc != CV_OK) {
        return rc;
    }

    rc = cv_compute_attestation_root(H_M_computed, bundle->timestamp,
                                      signer_hash, R_computed, faults);
    if (rc != CV_OK) {
        return rc;
    }
    evidence->attestation_root_valid = cv_hash_equal(R_computed, bundle->attestation_root);

    return CV_OK;
}

/*============================================================================
 * Binding Verification Helpers
 *============================================================================*/

/**
 * @brief Verify quant certificate binding
 */
bool cv_verify_bundle_quant_binding(const cv_bundle_t *bundle,
                                     const uint8_t expected_quant_cert_hash[32])
{
    if (!bundle || !expected_quant_cert_hash) {
        return false;
    }
    return cv_hash_equal(bundle->manifest.quant_cert_hash, expected_quant_cert_hash);
}

/**
 * @brief Get attestation root for binding verification
 */
void cv_get_attestation_root(const cv_bundle_t *bundle, uint8_t root_out[32])
{
    if (!bundle || !root_out) {
        return;
    }
    cv_hash_copy(root_out, bundle->attestation_root);
}

/*============================================================================
 * Entry Lookup
 *============================================================================*/

/**
 * @brief Find entry by name
 */
const cv_bundle_entry_t *cv_find_entry(const cv_bundle_manifest_t *manifest,
                                        const char *name)
{
    uint32_t i;

    if (!manifest || !name || !manifest->entries) {
        return NULL;
    }

    for (i = 0; i < manifest->entry_count; i++) {
        if (strcmp(manifest->entries[i].name, name) == 0) {
            return &manifest->entries[i];
        }
    }

    return NULL;
}

/**
 * @brief Get total bundle content size
 */
uint64_t cv_bundle_total_size(const cv_bundle_manifest_t *manifest)
{
    uint64_t total = 0;
    uint32_t i;

    if (!manifest || !manifest->entries) {
        return 0;
    }

    for (i = 0; i < manifest->entry_count; i++) {
        total += manifest->entries[i].size;
    }

    return total;
}
