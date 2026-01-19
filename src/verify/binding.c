/**
 * @file binding.c
 * @brief Cross-artifact binding verification implementation
 * @traceability CV-MATH-001 S9
 *
 * Verifies that all artifacts correctly reference each other,
 * forming a coherent provenance chain.
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include "cv_serialize.h"
#include <string.h>

/*============================================================================
 * Binding Names (for evidence reporting)
 *============================================================================*/

static const char *BINDING_FROM[] = {
    "data",
    "training",
    "quant",
    "bundle",
    "bundle",
    "policy"
};

static const char *BINDING_TO[] = {
    "training",
    "quant",
    "bundle",
    "inference",
    "ledger",
    "ledger"
};

static const char *BINDING_FIELD[] = {
    "data_root",
    "weights_hash",
    "certificate_hash",
    "attestation_root",
    "bundle_root",
    "policy_hash"
};

/*============================================================================
 * Binding Input Structure
 *============================================================================*/

/**
 * @brief All hashes needed for binding verification
 *
 * This structure collects the hash values from each artifact
 * that are used in cross-artifact bindings.
 */
typedef struct {
    /* From certifiable-data */
    uint8_t data_M_data[32];                    /**< Merkle root of batches */

    /* From certifiable-training */
    uint8_t training_data_root[32];             /**< Data root referenced by training */
    uint8_t training_final_weights_hash[32];    /**< Hash of final trained weights */

    /* From certifiable-quant */
    uint8_t quant_input_hash[32];               /**< Hash of input (FP32) weights */
    uint8_t quant_certificate_hash[32];         /**< Hash of quantization certificate */

    /* From certifiable-deploy */
    uint8_t bundle_quant_cert_hash[32];         /**< Quant cert hash in bundle manifest */
    uint8_t bundle_attestation_root[32];        /**< Bundle attestation root R */

    /* From certifiable-inference */
    uint8_t inference_bundle_root[32];          /**< Bundle root used for inference */

    /* From certifiable-monitor */
    uint8_t ledger_bundle_root[32];             /**< Bundle root in ledger genesis */
    uint8_t ledger_policy_hash[32];             /**< Policy hash in ledger genesis */

    /* From policy */
    uint8_t policy_hash[32];                    /**< H(JCS(policy)) */
} cv_binding_hashes_t;

/*============================================================================
 * Individual Binding Predicates
 * @traceability CV-MATH-001 S9.3
 *============================================================================*/

/**
 * @brief (1) Data -> Training binding
 *
 * VALID_BINDING_DT: training.data_root == data.M_data
 */
static bool verify_binding_data_training(const cv_binding_hashes_t *h,
                                          cv_binding_evidence_t *evidence)
{
    evidence->from = BINDING_FROM[0];
    evidence->to = BINDING_TO[0];
    evidence->field = BINDING_FIELD[0];
    cv_hash_copy(evidence->expected, h->data_M_data);
    cv_hash_copy(evidence->actual, h->training_data_root);
    evidence->valid = cv_hash_equal(h->data_M_data, h->training_data_root);
    return evidence->valid;
}

/**
 * @brief (2) Training -> Quant binding
 *
 * VALID_BINDING_TQ: quant.input_hash == training.final_weights_hash
 */
static bool verify_binding_training_quant(const cv_binding_hashes_t *h,
                                           cv_binding_evidence_t *evidence)
{
    evidence->from = BINDING_FROM[1];
    evidence->to = BINDING_TO[1];
    evidence->field = BINDING_FIELD[1];
    cv_hash_copy(evidence->expected, h->training_final_weights_hash);
    cv_hash_copy(evidence->actual, h->quant_input_hash);
    evidence->valid = cv_hash_equal(h->training_final_weights_hash, h->quant_input_hash);
    return evidence->valid;
}

/**
 * @brief (3) Quant -> Bundle binding
 *
 * VALID_BINDING_QB: bundle.quant_cert_hash == quant.certificate_hash
 */
static bool verify_binding_quant_bundle(const cv_binding_hashes_t *h,
                                         cv_binding_evidence_t *evidence)
{
    evidence->from = BINDING_FROM[2];
    evidence->to = BINDING_TO[2];
    evidence->field = BINDING_FIELD[2];
    cv_hash_copy(evidence->expected, h->quant_certificate_hash);
    cv_hash_copy(evidence->actual, h->bundle_quant_cert_hash);
    evidence->valid = cv_hash_equal(h->quant_certificate_hash, h->bundle_quant_cert_hash);
    return evidence->valid;
}

/**
 * @brief (4) Bundle -> Inference binding
 *
 * VALID_BINDING_BI: inference.bundle_root == bundle.attestation_root
 */
static bool verify_binding_bundle_inference(const cv_binding_hashes_t *h,
                                             cv_binding_evidence_t *evidence)
{
    evidence->from = BINDING_FROM[3];
    evidence->to = BINDING_TO[3];
    evidence->field = BINDING_FIELD[3];
    cv_hash_copy(evidence->expected, h->bundle_attestation_root);
    cv_hash_copy(evidence->actual, h->inference_bundle_root);
    evidence->valid = cv_hash_equal(h->bundle_attestation_root, h->inference_bundle_root);
    return evidence->valid;
}

/**
 * @brief (5) Bundle -> Ledger binding
 *
 * VALID_BINDING_BL: ledger.bundle_root == bundle.attestation_root
 */
static bool verify_binding_bundle_ledger(const cv_binding_hashes_t *h,
                                          cv_binding_evidence_t *evidence)
{
    evidence->from = BINDING_FROM[4];
    evidence->to = BINDING_TO[4];
    evidence->field = BINDING_FIELD[4];
    cv_hash_copy(evidence->expected, h->bundle_attestation_root);
    cv_hash_copy(evidence->actual, h->ledger_bundle_root);
    evidence->valid = cv_hash_equal(h->bundle_attestation_root, h->ledger_bundle_root);
    return evidence->valid;
}

/**
 * @brief (6) Policy -> Ledger binding
 *
 * VALID_BINDING_PL: ledger.policy_hash == H(JCS(policy))
 */
static bool verify_binding_policy_ledger(const cv_binding_hashes_t *h,
                                          cv_binding_evidence_t *evidence)
{
    evidence->from = BINDING_FROM[5];
    evidence->to = BINDING_TO[5];
    evidence->field = BINDING_FIELD[5];
    cv_hash_copy(evidence->expected, h->policy_hash);
    cv_hash_copy(evidence->actual, h->ledger_policy_hash);
    evidence->valid = cv_hash_equal(h->policy_hash, h->ledger_policy_hash);
    return evidence->valid;
}

/*============================================================================
 * Complete Binding Verification
 * @traceability CV-MATH-001 S9.4, S9.6
 *============================================================================*/

cv_result_t cv_verify_all_bindings(const cv_binding_hashes_t *hashes,
                                    cv_binding_evidence_t bindings[CV_BINDING_COUNT],
                                    uint32_t *bindings_passed,
                                    cv_fault_flags_t *faults)
{
    uint32_t passed = 0;

    if (!hashes || !bindings || !bindings_passed || !faults) {
        return CV_ERR_NULL;
    }

    /* (1) Data -> Training */
    if (verify_binding_data_training(hashes, &bindings[0])) {
        passed++;
    }

    /* (2) Training -> Quant */
    if (verify_binding_training_quant(hashes, &bindings[1])) {
        passed++;
    }

    /* (3) Quant -> Bundle */
    if (verify_binding_quant_bundle(hashes, &bindings[2])) {
        passed++;
    }

    /* (4) Bundle -> Inference */
    if (verify_binding_bundle_inference(hashes, &bindings[3])) {
        passed++;
    }

    /* (5) Bundle -> Ledger */
    if (verify_binding_bundle_ledger(hashes, &bindings[4])) {
        passed++;
    }

    /* (6) Policy -> Ledger */
    if (verify_binding_policy_ledger(hashes, &bindings[5])) {
        passed++;
    }

    *bindings_passed = passed;

    return CV_OK;
}

/*============================================================================
 * Binding Graph Helpers
 *============================================================================*/

/**
 * @brief Check if binding graph is fully connected
 *
 * @param bindings Array of binding evidence
 * @return true if all bindings valid (graph is connected)
 */
bool cv_binding_graph_connected(const cv_binding_evidence_t bindings[CV_BINDING_COUNT])
{
    uint32_t i;

    for (i = 0; i < CV_BINDING_COUNT; i++) {
        if (!bindings[i].valid) {
            return false;
        }
    }
    return true;
}

/**
 * @brief Find first broken binding in the chain
 *
 * @param bindings Array of binding evidence
 * @return Index of first broken binding, or CV_BINDING_COUNT if all valid
 */
uint32_t cv_find_broken_binding(const cv_binding_evidence_t bindings[CV_BINDING_COUNT])
{
    uint32_t i;

    for (i = 0; i < CV_BINDING_COUNT; i++) {
        if (!bindings[i].valid) {
            return i;
        }
    }
    return CV_BINDING_COUNT;
}
