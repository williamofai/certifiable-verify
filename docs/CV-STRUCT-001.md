# CV-STRUCT-001: Certifiable Verify Data Structure Specification

**Document ID:** CV-STRUCT-001  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:** All structures in this document are derived from CV-MATH-001 and implemented in `include/cv_types.h`.

---

## §1 Introduction

### §1.1 Purpose

This document specifies all data structures for certifiable-verify. Every structure is derived from the mathematical definitions in CV-MATH-001 and serves as the authoritative reference for implementation.

### §1.2 Scope

This specification covers:
- Result and error codes
- Fault flags
- Stage identifiers
- Evidence structures
- Binding structures
- Report structures
- Replay structures
- Configuration structures

### §1.3 Notation

| Notation | Meaning |
|----------|---------|
| `uint8_t[32]` | 32-byte array (SHA-256 hash) |
| `Q16.16` | Fixed-point: 16 integer bits, 16 fractional bits |
| `SHALL` | Mandatory requirement |
| `→` | Maps to / derived from |

### §1.4 Document Alignment

| Topic | CV-MATH-001 | CV-STRUCT-001 | Implementation |
|-------|-------------|---------------|----------------|
| Result codes | §14.1 | §2 | `cv_types.h` |
| Fault flags | §14.2 | §3 | `cv_types.h` |
| Stages | §2.1 | §4 | `cv_types.h` |
| Evidence | §2.3 | §5 | `cv_types.h` |
| Bindings | §9.5 | §6 | `cv_types.h` |
| Report | §10.1 | §7 | `cv_types.h` |
| Replay | §11 | §8 | `replay.c` |
| Batch info | §3.2 | §9 | `cv_types.h` |

---

## §2 Result Codes

**Traceability:** CV-MATH-001 §14.1

### §2.1 Definition

```c
typedef enum {
    CV_OK = 0,              /**< Success */
    CV_ERR_NULL,            /**< Null pointer argument */
    CV_ERR_INVALID,         /**< Invalid argument value */
    CV_ERR_OVERFLOW,        /**< Arithmetic overflow */
    CV_ERR_UNDERFLOW,       /**< Arithmetic underflow */
    CV_ERR_HASH_MISMATCH,   /**< Hash comparison failed */
    CV_ERR_CHAIN_BROKEN,    /**< Hash chain verification failed */
    CV_ERR_BINDING_FAILED,  /**< Cross-artifact binding invalid */
    CV_ERR_IO,              /**< I/O error */
    CV_ERR_PARSE,           /**< Parse error */
    CV_ERR_NOT_IMPLEMENTED  /**< Feature not yet implemented */
} cv_result_t;
```

### §2.2 Usage Rules

1. All public functions SHALL return `cv_result_t`
2. `CV_OK` (value 0) indicates success
3. All error codes are negative conceptually but represented as positive enum values
4. Functions SHALL check for null pointers before any operation

### §2.3 Error Propagation

```
IF any operation returns rc != CV_OK:
    RETURN rc immediately (do not continue)
```

---

## §3 Fault Flags

**Traceability:** CV-MATH-001 §14.2

### §3.1 Definition

```c
typedef struct {
    uint32_t overflow    : 1;   /**< Saturated high */
    uint32_t underflow   : 1;   /**< Saturated low */
    uint32_t div_zero    : 1;   /**< Division by zero attempted */
    uint32_t domain      : 1;   /**< Invalid input domain */
    uint32_t precision   : 1;   /**< Precision loss detected */
    uint32_t _reserved   : 27;  /**< Reserved for future use */
} cv_fault_flags_t;
```

### §3.2 Semantics

| Flag | Set When | Implication |
|------|----------|-------------|
| `overflow` | Result exceeded `INT32_MAX` | Value saturated to `INT32_MAX` |
| `underflow` | Result below `INT32_MIN` | Value saturated to `INT32_MIN` |
| `div_zero` | Divisor was zero | Result set to `INT32_MAX` or 0 |
| `domain` | Input outside valid range | Operation skipped or clamped |
| `precision` | Significant bits lost | Result may be inaccurate |

### §3.3 Sticky Behavior

Fault flags are **sticky**: once set, they remain set until explicitly cleared.

```c
static inline bool cv_has_fault(const cv_fault_flags_t *f) {
    return f->overflow || f->underflow || f->div_zero || 
           f->domain || f->precision;
}

static inline void cv_clear_faults(cv_fault_flags_t *f) {
    memset(f, 0, sizeof(*f));
}
```

### §3.4 Propagation

Every function that can fail SHALL accept a `cv_fault_flags_t *faults` parameter and OR its flags into the accumulator.

---

## §4 Stage Identifiers

**Traceability:** CV-MATH-001 §2.1

### §4.1 Definition

```c
typedef enum {
    CV_STAGE_DATA      = 0,   /**< Data provenance (Merkle root) */
    CV_STAGE_TRAINING  = 1,   /**< Training proof (gradient chain) */
    CV_STAGE_QUANT     = 2,   /**< Quantization certificate */
    CV_STAGE_DEPLOY    = 3,   /**< Bundle attestation */
    CV_STAGE_INFERENCE = 4,   /**< Inference results */
    CV_STAGE_MONITOR   = 5,   /**< Monitor ledger */
    CV_STAGE_VERIFY    = 6    /**< Cross-stage binding */
} cv_stage_t;

#define CV_STAGE_COUNT 7
```

### §4.2 Pipeline Order

Stages are numbered in pipeline execution order:

```
DATA(0) → TRAINING(1) → QUANT(2) → DEPLOY(3) → INFERENCE(4) → MONITOR(5)
                                                                    ↓
                                                              VERIFY(6)
```

### §4.3 Stage Names

```c
static inline const char *cv_stage_name(cv_stage_t stage) {
    static const char *names[] = {
        "data", "training", "quant", "deploy", 
        "inference", "monitor", "verify"
    };
    return (stage < CV_STAGE_COUNT) ? names[stage] : "unknown";
}
```

---

## §5 Evidence Structures

**Traceability:** CV-MATH-001 §2.3

### §5.1 Evidence Type Enumeration

```c
typedef enum {
    CV_EVIDENCE_HASH,     /**< Hash comparison (expected vs computed) */
    CV_EVIDENCE_BOUND,    /**< Value within bounds check */
    CV_EVIDENCE_CHAIN,    /**< Hash chain verification */
    CV_EVIDENCE_REPLAY    /**< Full replay verification */
} cv_evidence_type_t;
```

### §5.2 Hash Evidence

**Traceability:** CV-MATH-001 §2.3.1

```c
typedef struct {
    cv_evidence_type_t type;    /**< Always CV_EVIDENCE_HASH */
    uint8_t expected[32];       /**< Expected SHA-256 hash */
    uint8_t computed[32];       /**< Computed SHA-256 hash */
    bool match;                 /**< true iff expected == computed */
} cv_hash_evidence_t;
```

**Invariant:** `match == (memcmp(expected, computed, 32) == 0)`

### §5.3 Bound Evidence

**Traceability:** CV-MATH-001 §2.3.2

```c
typedef struct {
    cv_evidence_type_t type;    /**< Always CV_EVIDENCE_BOUND */
    int32_t value;              /**< Observed value */
    int32_t min;                /**< Minimum allowed (inclusive) */
    int32_t max;                /**< Maximum allowed (inclusive) */
    bool within;                /**< true iff min <= value <= max */
} cv_bound_evidence_t;
```

**Invariant:** `within == (min <= value && value <= max)`

### §5.4 Chain Evidence

**Traceability:** CV-MATH-001 §2.3.3

```c
typedef struct {
    cv_evidence_type_t type;    /**< Always CV_EVIDENCE_CHAIN */
    uint64_t length;            /**< Total entries in chain */
    uint64_t verified;          /**< Entries successfully verified */
    uint64_t first_failure;     /**< Index of first failure (or length if none) */
    bool all_valid;             /**< true iff verified == length */
} cv_chain_evidence_t;
```

**Invariant:** `all_valid == (verified == length)`

### §5.5 Replay Evidence

**Traceability:** CV-MATH-001 §11

```c
typedef struct {
    cv_evidence_type_t type;    /**< Always CV_EVIDENCE_REPLAY */
    cv_stage_t stage;           /**< Which stage was replayed */
    uint8_t expected[32];       /**< Expected hash from artifacts */
    uint8_t computed[32];       /**< Hash computed during replay */
    bool match;                 /**< true iff expected == computed */
    uint64_t steps_verified;    /**< Number of steps/samples replayed */
    uint64_t duration_us;       /**< Replay duration in microseconds */
} cv_replay_evidence_t;
```

### §5.6 Evidence Union

```c
typedef union {
    cv_evidence_type_t type;    /**< Discriminator (first field of all) */
    cv_hash_evidence_t hash;
    cv_bound_evidence_t bound;
    cv_chain_evidence_t chain;
    cv_replay_evidence_t replay;
} cv_evidence_t;
```

**Usage:** Check `evidence.type` to determine which member to access.

---

## §6 Binding Structures

**Traceability:** CV-MATH-001 §9.5

### §6.1 Binding Evidence

```c
typedef struct {
    const char *from;           /**< Source artifact (e.g., "quant") */
    const char *to;             /**< Target artifact (e.g., "deploy") */
    const char *field;          /**< Field name (e.g., "certificate_hash") */
    uint8_t expected[32];       /**< Hash in target artifact */
    uint8_t actual[32];         /**< Hash computed from source */
    bool valid;                 /**< true iff expected == actual */
} cv_binding_evidence_t;
```

### §6.2 Binding Count

```c
#define CV_BINDING_COUNT 6
```

The six mandatory bindings are:

| Index | From | To | Field | Description |
|-------|------|-----|-------|-------------|
| 0 | data | training | `data_merkle_root` | Training used this data |
| 1 | training | quant | `weights_hash` | Quant used these weights |
| 2 | quant | deploy | `certificate_hash` | Bundle contains this cert |
| 3 | deploy | inference | `bundle_root` | Inference loaded this bundle |
| 4 | inference | monitor | `predictions_hash` | Monitor observed these outputs |
| 5 | deploy | monitor | `attestation_root` | Monitor bound to this bundle |

---

## §7 Report Structure

**Traceability:** CV-MATH-001 §10.1

### §7.1 Stage Result

```c
typedef struct {
    cv_stage_t stage;           /**< Which stage */
    bool valid;                 /**< Stage verification passed */
    cv_evidence_t evidence;     /**< Detailed evidence */
    uint64_t duration_us;       /**< Verification time in microseconds */
} cv_stage_result_t;
```

### §7.2 Verification Mode

```c
typedef enum {
    CV_MODE_HASH_ONLY = 0,      /**< Hash chain verification only */
    CV_MODE_FULL_REPLAY = 1     /**< Full deterministic replay */
} cv_mode_t;
```

### §7.3 Verification Report

```c
typedef struct {
    /* Header */
    char version[16];                   /**< Report format version (e.g., "1.0.0") */
    cv_mode_t mode;                     /**< Verification mode used */
    char platform[32];                  /**< Platform identifier */
    uint64_t timestamp;                 /**< Unix timestamp (seconds) */
    uint8_t verifier_hash[32];          /**< H_V — hash of verifier binary */
    
    /* Stage results */
    cv_stage_result_t stages[CV_STAGE_COUNT];
    uint32_t stages_passed;             /**< Count of stages with valid == true */
    
    /* Binding results */
    cv_binding_evidence_t bindings[CV_BINDING_COUNT];
    uint32_t bindings_passed;           /**< Count of bindings with valid == true */
    
    /* Summary */
    bool pipeline_valid;                /**< true iff all stages AND bindings valid */
    uint8_t report_hash[32];            /**< Self-hash for integrity */
} cv_report_t;
```

### §7.4 Report Validity

```
pipeline_valid = (stages_passed == CV_STAGE_COUNT) AND 
                 (bindings_passed == CV_BINDING_COUNT)
```

### §7.5 Report Hash Computation

**Traceability:** CV-MATH-001 §10.3

The report hash is computed over all fields EXCEPT `report_hash` itself:

```
H_R = SHA256("CV:REPORT:v1" || version || mode || platform || 
             timestamp || H_V || stages[0..6] || bindings[0..5] || 
             stages_passed || bindings_passed || pipeline_valid)
```

---

## §8 Replay Structures

**Traceability:** CV-MATH-001 §11

### §8.1 Replay Stage Enumeration

```c
typedef enum {
    CV_REPLAY_DATA = 0,         /**< Recompute Merkle root from batches */
    CV_REPLAY_TRAINING = 1,     /**< Re-run all training steps */
    CV_REPLAY_QUANT = 2,        /**< Re-quantize FP32 → Q16.16 */
    CV_REPLAY_DEPLOY = 3,       /**< Recreate bundle, verify attestation */
    CV_REPLAY_INFERENCE = 4,    /**< Re-run inference, verify predictions */
    CV_REPLAY_MONITOR = 5       /**< Replay monitoring, verify ledger */
} cv_replay_stage_t;

#define CV_REPLAY_STAGE_COUNT 6
```

### §8.2 Replay Configuration

```c
typedef struct {
    bool enable_data_replay;        /**< Enable data stage replay */
    bool enable_training_replay;    /**< Enable training stage replay */
    bool enable_quant_replay;       /**< Enable quant stage replay */
    bool enable_deploy_replay;      /**< Enable deploy stage replay */
    bool enable_inference_replay;   /**< Enable inference stage replay */
    bool enable_monitor_replay;     /**< Enable monitor stage replay */
    
    uint64_t max_training_steps;    /**< Limit for testing (0 = no limit) */
    uint64_t max_inference_samples; /**< Limit for testing (0 = no limit) */
    
    bool verbose;                   /**< Print progress during replay */
} cv_replay_config_t;
```

### §8.3 Replay Stage Result

```c
typedef struct {
    cv_replay_stage_t stage;        /**< Which stage */
    bool completed;                 /**< Replay finished (may still mismatch) */
    bool match;                     /**< Computed hash matches expected */
    uint8_t expected_hash[32];      /**< Expected hash from artifacts */
    uint8_t computed_hash[32];      /**< Hash computed during replay */
    uint64_t steps_executed;        /**< Steps/samples processed */
    uint64_t duration_us;           /**< Replay time in microseconds */
    const char *error_message;      /**< Error description (NULL if success) */
} cv_replay_stage_result_t;
```

### §8.4 Replay Result

```c
typedef struct {
    cv_replay_stage_result_t stages[CV_REPLAY_STAGE_COUNT];
    uint32_t stages_completed;      /**< Count of stages with completed == true */
    uint32_t stages_matched;        /**< Count of stages with match == true */
    bool all_matched;               /**< true iff all completed stages matched */
    uint64_t total_duration_us;     /**< Total replay time */
} cv_replay_result_t;
```

---

## §9 Batch Information

**Traceability:** CV-MATH-001 §3.2

### §9.1 Definition

```c
typedef struct {
    uint32_t epoch;             /**< Training epoch (0-indexed) */
    uint32_t batch_idx;         /**< Batch index within epoch */
    uint32_t sample_count;      /**< Number of samples in batch */
    const uint8_t *samples;     /**< Raw sample data (caller-owned) */
    size_t samples_len;         /**< Length of samples buffer in bytes */
} cv_batch_info_t;
```

### §9.2 Canonical Ordering

Batches MUST be processed in canonical order:

```
ORDER BY (epoch ASC, batch_idx ASC)
```

### §9.3 Batch Hash Computation

**Traceability:** CV-MATH-001 §3.2

```
H_batch = SHA256("CV:BATCH:v1" || epoch[4] || batch_idx[4] || 
                 sample_count[4] || samples)
```

Where `[4]` denotes 4-byte little-endian encoding.

---

## §10 Configuration Structure

**Traceability:** CV-MATH-001 §2

### §10.1 Definition

```c
typedef struct {
    cv_mode_t mode;                 /**< CV_MODE_HASH_ONLY or CV_MODE_FULL_REPLAY */
    const char *data_path;          /**< Path to data artifacts */
    const char *policy_path;        /**< Path to COE policy JSON */
    const char *artifacts_path;     /**< Path to pipeline artifacts directory */
    const char *golden_path;        /**< Path to golden reference (NULL to skip) */
    const char *output_path;        /**< Path for JSON report (NULL for none) */
    bool verbose;                   /**< Enable verbose output */
} cv_config_t;
```

### §10.2 Path Requirements

- All paths SHALL be null-terminated strings
- Paths MAY be absolute or relative to current working directory
- NULL paths indicate the corresponding feature is disabled

---

## §11 Hash Domain Separation Tags

**Traceability:** CV-MATH-001 Appendix A

### §11.1 Tag Definitions

| Tag | Value | Used For |
|-----|-------|----------|
| `CV_TAG_BATCH` | `"CV:BATCH:v1"` | Batch hash |
| `CV_TAG_MERKLE_NODE` | `"CV:MERKLE:v1"` | Internal Merkle node |
| `CV_TAG_MERKLE_LEAF` | `"CV:LEAF:v1"` | Merkle leaf |
| `CV_TAG_TRAINING` | `"CV:TRAINING:v1"` | Training step hash |
| `CV_TAG_QUANT` | `"CV:QUANT:v1"` | Quantization output |
| `CV_TAG_MANIFEST` | `"CV:MANIFEST:v1"` | Bundle manifest |
| `CV_TAG_ATTEST` | `"CV:ATTEST:v1"` | Attestation |
| `CV_TAG_INFERENCE` | `"CV:INFERENCE:v1"` | Inference output |
| `CV_TAG_LEDGER_GENESIS` | `"CV:LEDGER:GENESIS:v1"` | Ledger genesis |
| `CV_TAG_LEDGER_ENTRY` | `"CV:LEDGER:v1"` | Ledger entry |
| `CV_TAG_BINDING` | `"CV:BINDING:v1"` | Cross-artifact binding |
| `CV_TAG_REPORT` | `"CV:REPORT:v1"` | Verification report |
| `CV_TAG_GOLDEN` | `"CV:GOLDEN:v1"` | Golden reference |

### §11.2 Implementation

```c
#define CV_TAG_BATCH            "CV:BATCH:v1"
#define CV_TAG_MERKLE_NODE      "CV:MERKLE:v1"
#define CV_TAG_MERKLE_LEAF      "CV:LEAF:v1"
#define CV_TAG_TRAINING         "CV:TRAINING:v1"
#define CV_TAG_QUANT            "CV:QUANT:v1"
#define CV_TAG_MANIFEST         "CV:MANIFEST:v1"
#define CV_TAG_ATTEST           "CV:ATTEST:v1"
#define CV_TAG_INFERENCE        "CV:INFERENCE:v1"
#define CV_TAG_LEDGER_GENESIS   "CV:LEDGER:GENESIS:v1"
#define CV_TAG_LEDGER_ENTRY     "CV:LEDGER:v1"
#define CV_TAG_BINDING          "CV:BINDING:v1"
#define CV_TAG_REPORT           "CV:REPORT:v1"
#define CV_TAG_GOLDEN           "CV:GOLDEN:v1"
```

---

## §12 Serialization Rules

**Traceability:** CV-MATH-001 Appendix B

### §12.1 Integer Encoding

All integers are serialized as **little-endian**:

| Type | Bytes | Encoding |
|------|-------|----------|
| `uint8_t` | 1 | Direct |
| `uint16_t` | 2 | Little-endian |
| `uint32_t` | 4 | Little-endian |
| `uint64_t` | 8 | Little-endian |
| `int32_t` | 4 | Little-endian (two's complement) |

### §12.2 Hash Serialization

SHA-256 hashes are serialized as 32 raw bytes (not hex-encoded).

### §12.3 String Serialization

Strings are serialized as:
```
length[4] || utf8_bytes[length]
```

Where `length` is a 4-byte little-endian unsigned integer.

### §12.4 Boolean Serialization

```c
bool → uint8_t: false = 0x00, true = 0x01
```

---

## §13 Memory Layout Requirements

### §13.1 Alignment

All structures SHALL be naturally aligned:
- 1-byte fields: no alignment requirement
- 2-byte fields: 2-byte aligned
- 4-byte fields: 4-byte aligned
- 8-byte fields: 8-byte aligned
- Pointers: platform word-aligned

### §13.2 Padding

Structures MAY contain padding for alignment. Do NOT hash structures directly; serialize field-by-field.

### §13.3 Static Allocation

All structures are designed for static allocation. No `malloc`/`free` in hot paths.

---

## §14 Implementation Checklist

### §14.1 Required Types (cv_types.h)

```
☑ cv_result_t
☑ cv_fault_flags_t
☑ cv_stage_t
☑ cv_mode_t
☑ cv_evidence_type_t
☑ cv_hash_evidence_t
☑ cv_bound_evidence_t
☑ cv_chain_evidence_t
☑ cv_replay_evidence_t
☑ cv_evidence_t
☑ cv_binding_evidence_t
☑ cv_stage_result_t
☑ cv_report_t
☑ cv_batch_info_t
☑ cv_config_t
```

### §14.2 Required Types (replay.c)

```
☑ cv_replay_stage_t
☑ cv_replay_config_t
☑ cv_replay_stage_result_t
☑ cv_replay_result_t
```

---

## Appendix A: Size Summary

| Structure | Approximate Size | Notes |
|-----------|------------------|-------|
| `cv_fault_flags_t` | 4 bytes | Bitfield |
| `cv_hash_evidence_t` | 68 bytes | 4 + 32 + 32 |
| `cv_bound_evidence_t` | 20 bytes | 4 + 4 + 4 + 4 + 4 |
| `cv_chain_evidence_t` | 28 bytes | 4 + 8 + 8 + 8 |
| `cv_replay_evidence_t` | 92 bytes | 4 + 4 + 32 + 32 + 4 + 8 + 8 |
| `cv_evidence_t` | 92 bytes | Union (max member) |
| `cv_binding_evidence_t` | ~88 bytes | Pointers + hashes |
| `cv_stage_result_t` | ~108 bytes | Includes evidence union |
| `cv_report_t` | ~1.5 KB | Full report |
| `cv_replay_result_t` | ~700 bytes | Full replay result |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

**Document Status:** Final

**Implementation:** `include/cv_types.h`, `src/verify/replay.c`

**Traceability:** All structures trace to CV-MATH-001 sections as noted.

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
