/**
 * @file cv_types.h
 * @brief Core types for certifiable-verify
 * @traceability CV-MATH-001 §2
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#ifndef CV_TYPES_H
#define CV_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*============================================================================
 * Result Codes
 *============================================================================*/

typedef enum {
    CV_OK = 0,
    CV_ERR_NULL,
    CV_ERR_DOMAIN,
    CV_ERR_OVERFLOW,
    CV_ERR_HASH,
    CV_ERR_VERIFY,
    CV_ERR_BINDING,
    CV_ERR_REPLAY
} cv_result_t;

/*============================================================================
 * Fault Flags (from certifiable-monitor)
 *============================================================================*/

typedef struct {
    uint32_t overflow    : 1;
    uint32_t underflow   : 1;
    uint32_t div_zero    : 1;
    uint32_t domain      : 1;
    uint32_t precision   : 1;
    uint32_t hash_fail   : 1;
    uint32_t _reserved   : 26;
} cv_fault_flags_t;

static inline bool cv_has_fault(const cv_fault_flags_t *f) {
    return f->overflow || f->underflow || f->div_zero || 
           f->domain || f->precision || f->hash_fail;
}

static inline void cv_clear_faults(cv_fault_flags_t *f) {
    f->overflow = 0;
    f->underflow = 0;
    f->div_zero = 0;
    f->domain = 0;
    f->precision = 0;
    f->hash_fail = 0;
}

/*============================================================================
 * Verification Mode
 * @traceability CV-MATH-001 §1.3
 *============================================================================*/

typedef enum {
    CV_MODE_HASH_ONLY = 0,      /**< Chain verification only (fast) */
    CV_MODE_FULL_REPLAY = 1     /**< Complete deterministic replay (slow) */
} cv_mode_t;

/*============================================================================
 * Stage Identifiers
 * @traceability CV-MATH-001 §2.1
 *============================================================================*/

typedef enum {
    CV_STAGE_DATA = 0,
    CV_STAGE_TRAINING = 1,
    CV_STAGE_QUANT = 2,
    CV_STAGE_DEPLOY = 3,
    CV_STAGE_INFERENCE = 4,
    CV_STAGE_MONITOR = 5,
    CV_STAGE_VERIFY = 6
} cv_stage_t;

#define CV_STAGE_COUNT 7

/*============================================================================
 * Batch Information (for full replay verification)
 * @traceability CV-MATH-001 §3.2
 *============================================================================*/

typedef struct {
    uint32_t epoch;
    uint32_t batch_idx;
    uint32_t sample_count;
    const uint8_t *samples;
    size_t samples_len;
} cv_batch_info_t;

/*============================================================================
 * Evidence Types
 * @traceability CV-MATH-001 §2.3
 *============================================================================*/

typedef enum {
    CV_EVIDENCE_HASH,           /**< Hash comparison */
    CV_EVIDENCE_BOUND,          /**< Value within bounds */
    CV_EVIDENCE_CHAIN,          /**< Hash chain verification */
    CV_EVIDENCE_REPLAY          /**< Replay verification */
} cv_evidence_type_t;

typedef struct {
    cv_evidence_type_t type;
    uint8_t expected[32];
    uint8_t computed[32];
    bool match;
} cv_hash_evidence_t;

typedef struct {
    cv_evidence_type_t type;
    int32_t value;
    int32_t min;
    int32_t max;
    bool within;
} cv_bound_evidence_t;

typedef struct {
    cv_evidence_type_t type;
    uint64_t length;
    uint64_t verified;
    uint64_t first_failure;
    bool all_valid;
} cv_chain_evidence_t;

typedef struct {
    cv_evidence_type_t type;
    cv_stage_t stage;
    uint8_t expected[32];
    uint8_t computed[32];
    bool match;
    uint64_t steps_verified;
    uint64_t duration_us;
} cv_replay_evidence_t;

/* Generic evidence union */
typedef union {
    cv_evidence_type_t type;
    cv_hash_evidence_t hash;
    cv_bound_evidence_t bound;
    cv_chain_evidence_t chain;
    cv_replay_evidence_t replay;
} cv_evidence_t;

/*============================================================================
 * Binding Evidence
 * @traceability CV-MATH-001 §9.5
 *============================================================================*/

typedef struct {
    const char *from;
    const char *to;
    const char *field;
    uint8_t expected[32];
    uint8_t actual[32];
    bool valid;
} cv_binding_evidence_t;

#define CV_BINDING_COUNT 6

/*============================================================================
 * Stage Result
 *============================================================================*/

typedef struct {
    cv_stage_t stage;
    bool valid;
    cv_evidence_t evidence;
    uint64_t duration_us;
} cv_stage_result_t;

/*============================================================================
 * Verification Report
 * @traceability CV-MATH-001 §10.1
 *============================================================================*/

typedef struct {
    /* Header */
    char version[16];
    cv_mode_t mode;
    char platform[32];
    uint64_t timestamp;
    uint8_t verifier_hash[32];          /**< H_V — hash of verifier binary */
    
    /* Stage results */
    cv_stage_result_t stages[CV_STAGE_COUNT];
    uint32_t stages_passed;
    
    /* Binding results */
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t bindings_passed;
    
    /* Summary */
    bool pipeline_valid;
    uint8_t report_hash[32];
} cv_report_t;

#ifdef __cplusplus
}
#endif

#endif /* CV_TYPES_H */
