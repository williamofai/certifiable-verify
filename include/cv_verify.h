/**
 * @file cv_verify.h
 * @brief Main verification API
 * @traceability CV-MATH-001 §2-§9
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#ifndef CV_VERIFY_H
#define CV_VERIFY_H

#include "cv_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*============================================================================
 * Configuration
 *============================================================================*/

typedef struct {
    cv_mode_t mode;
    const char *data_path;
    const char *policy_path;
    const char *artifacts_path;
    const char *golden_path;            /**< NULL to skip golden comparison */
    const char *output_path;            /**< NULL for no JSON output */
    bool verbose;
} cv_config_t;

/*============================================================================
 * Artifact Structures (Opaque - defined in implementation)
 *============================================================================*/

typedef struct cv_artifacts cv_artifacts_t;

/*============================================================================
 * Main API
 *============================================================================*/

/**
 * @brief Load artifacts from directory
 * @traceability CV-MATH-001 §2
 */
cv_result_t cv_load_artifacts(const char *path, 
                               cv_artifacts_t **artifacts,
                               cv_fault_flags_t *faults);

/**
 * @brief Free loaded artifacts
 */
void cv_free_artifacts(cv_artifacts_t *artifacts);

/**
 * @brief Run verification (hash-only or full replay based on config)
 * @traceability CV-MATH-001 §2.1
 */
cv_result_t cv_verify(const cv_config_t *config,
                      const cv_artifacts_t *artifacts,
                      cv_report_t *report,
                      cv_fault_flags_t *faults);

/**
 * @brief Run hash-only verification
 * @traceability CV-MATH-001 §3-§9
 */
cv_result_t cv_verify_hash_only(const cv_artifacts_t *artifacts,
                                 cv_report_t *report,
                                 cv_fault_flags_t *faults);

/**
 * @brief Run full replay verification
 * @traceability CV-MATH-001 §11
 */
cv_result_t cv_verify_full_replay(const cv_config_t *config,
                                   const cv_artifacts_t *artifacts,
                                   cv_report_t *report,
                                   cv_fault_flags_t *faults);

/*============================================================================
 * Individual Stage Verification (Hash-Only)
 *============================================================================*/

/**
 * @brief Verify data provenance
 * @traceability CV-MATH-001 §3
 */
cv_result_t cv_verify_data(const cv_artifacts_t *artifacts,
                           cv_stage_result_t *result,
                           cv_fault_flags_t *faults);

/**
 * @brief Verify training proof
 * @traceability CV-MATH-001 §4
 */
cv_result_t cv_verify_training(const cv_artifacts_t *artifacts,
                                cv_stage_result_t *result,
                                cv_fault_flags_t *faults);

/**
 * @brief Verify quantization certificate
 * @traceability CV-MATH-001 §5
 */
cv_result_t cv_verify_quant(const cv_artifacts_t *artifacts,
                            cv_stage_result_t *result,
                            cv_fault_flags_t *faults);

/**
 * @brief Verify bundle attestation
 * @traceability CV-MATH-001 §6
 */
cv_result_t cv_verify_bundle(const cv_artifacts_t *artifacts,
                              cv_stage_result_t *result,
                              cv_fault_flags_t *faults);

/**
 * @brief Verify inference results
 * @traceability CV-MATH-001 §7
 */
cv_result_t cv_verify_inference(const cv_artifacts_t *artifacts,
                                 cv_stage_result_t *result,
                                 cv_fault_flags_t *faults);

/**
 * @brief Verify ledger chain
 * @traceability CV-MATH-001 §8
 */
cv_result_t cv_verify_ledger(const cv_artifacts_t *artifacts,
                              cv_stage_result_t *result,
                              cv_fault_flags_t *faults);

/**
 * @brief Verify cross-artifact bindings
 * @traceability CV-MATH-001 §9
 */
cv_result_t cv_verify_binding(const cv_artifacts_t *artifacts,
                               cv_binding_evidence_t bindings[CV_BINDING_COUNT],
                               cv_fault_flags_t *faults);

/*============================================================================
 * Report Functions
 *============================================================================*/

/**
 * @brief Write report to JSON file
 * @traceability CV-MATH-001 §10.3
 */
cv_result_t cv_write_report(const cv_report_t *report,
                            const char *path,
                            cv_fault_flags_t *faults);

/**
 * @brief Compute report hash
 * @traceability CV-MATH-001 §10.2
 */
cv_result_t cv_hash_report(cv_report_t *report,
                           cv_fault_flags_t *faults);

/*============================================================================
 * Utility Functions
 *============================================================================*/

/**
 * @brief Get platform identifier
 * @traceability CV-MATH-001 §13
 */
const char *cv_get_platform(void);

/**
 * @brief Get current timestamp (microseconds since epoch)
 */
uint64_t cv_get_timestamp(void);

/**
 * @brief Get high-resolution time (microseconds)
 */
uint64_t cv_get_time_us(void);

/**
 * @brief Compute verifier binary hash
 * @traceability CV-MATH-001 §1.6
 */
cv_result_t cv_compute_verifier_hash(uint8_t hash_out[32],
                                      cv_fault_flags_t *faults);

#ifdef __cplusplus
}
#endif

#endif /* CV_VERIFY_H */
