# SRS-005-INFERENCE: Inference Hash Verification

**Document ID:** SRS-005-INFERENCE  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:**
- **Upstream:** CV-MATH-001 §7 (Inference Results Verification)
- **Structures:** CV-STRUCT-001 §5.2

---

## 1. Purpose

This document specifies the software requirements for verifying inference results in the certifiable-verify pipeline. Inference hash verification ensures that the model produces bit-identical predictions given the same inputs.

---

## 2. Scope

This specification covers:
- Predictions hash verification
- Inference output hash computation
- Batch prediction verification
- Full inference replay verification (stub)

---

## 3. Definitions

| Term | Definition |
|------|------------|
| **Inference** | Forward pass through the quantized model |
| **Predictions** | Model outputs for a set of inputs |
| **Predictions Hash** | SHA-256 of serialized prediction outputs |
| **Deterministic Inference** | Bit-identical outputs for identical inputs |

---

## 4. Requirements

### REQ-INF-001: Predictions Hash Verification

**SHALL** verify predictions hash matches expected value from artifacts.

**Predicate:**
```
VALID_INFERENCE_HASH(H_expected) ≡ (H_predictions == H_expected)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-INF-001.1 | Hash comparison SHALL be constant-time | Test |
| REQ-INF-001.2 | Result SHALL be recorded in cv_hash_evidence_t | Test |
| REQ-INF-001.3 | Both expected and computed hashes SHALL be preserved | Test |

**Rationale:** Hash verification proves inference reproducibility.

**Traceability:** CV-MATH-001 §7.2

---

### REQ-INF-002: Predictions Hash Computation

**SHALL** compute predictions hash using domain-separated SHA-256.

**Formula:**
```
H_pred = SHA256("CV:INFERENCE:v1" || sample_count[4] || predictions)
```

Where:
- `sample_count[4]` = 4-byte little-endian sample count
- `predictions` = Concatenated Q16.16 outputs (little-endian)

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-INF-002.1 | Domain tag "CV:INFERENCE:v1" SHALL prefix input | Test |
| REQ-INF-002.2 | Sample count SHALL be serialized as 4-byte little-endian | Test |
| REQ-INF-002.3 | Predictions SHALL be serialized as Q16.16 little-endian | Test |
| REQ-INF-002.4 | Prediction order SHALL match input order | Test |

**Rationale:** Deterministic serialization ensures reproducible hashes.

**Traceability:** CV-MATH-001 §7.3

---

### REQ-INF-003: Canonical Input Ordering

**SHALL** process inference inputs in canonical order.

**Order:** Inputs processed in the order provided (array index order).

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-INF-003.1 | Input order SHALL be preserved | Test |
| REQ-INF-003.2 | Output order SHALL match input order | Test |
| REQ-INF-003.3 | Reordering SHALL produce different hash | Test |

**Rationale:** Canonical ordering ensures reproducible results.

**Traceability:** CV-MATH-001 §7.4

---

### REQ-INF-004: Bundle Binding Verification

**SHALL** verify inference results are bound to correct bundle.

**Predicate:**
```
VALID_BUNDLE_BINDING(inference, bundle) ≡ 
    (inference.bundle_root == bundle.attestation_root)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-INF-004.1 | Bundle root in inference artifacts SHALL be verified | Test |
| REQ-INF-004.2 | Mismatch SHALL be recorded as binding failure | Test |

**Rationale:** Binding prevents inference from wrong model version.

**Traceability:** CV-MATH-001 §7.5

---

### REQ-INF-005: Inference Replay Verification (Stub)

**SHALL** define interface for full inference replay.

**Note:** Full implementation requires integration with certifiable-inference library.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-INF-005.1 | Interface SHALL accept inference configuration | Analysis |
| REQ-INF-005.2 | Interface SHALL accept expected predictions hash | Test |
| REQ-INF-005.3 | Stub SHALL return "not implemented" status | Test |
| REQ-INF-005.4 | Stub SHALL NOT crash or cause undefined behavior | Test |

**Rationale:** Interface stability enables future integration.

**Traceability:** CV-MATH-001 §11.7

---

### REQ-INF-006: Error Handling

**SHALL** handle error conditions gracefully.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-INF-006.1 | NULL expected hash SHALL return CV_ERR_NULL | Test |
| REQ-INF-006.2 | NULL result pointer SHALL return CV_ERR_NULL | Test |
| REQ-INF-006.3 | NULL faults pointer SHALL return CV_ERR_NULL | Test |
| REQ-INF-006.4 | Empty predictions SHALL be handled gracefully | Test |

**Rationale:** Defensive programming prevents undefined behavior.

**Traceability:** CV-MATH-001 §14

---

## 5. Interface Specification

### 5.1 Functions

```c
/**
 * @brief Verify inference predictions hash (hash-only mode)
 * @param expected_hash Expected predictions hash from artifacts
 * @param computed_hash Predictions hash from loaded artifacts
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success (check evidence.match for result)
 * @traceability REQ-INF-001
 */
cv_result_t cv_verify_inference_hash(const uint8_t expected_hash[32],
                                      const uint8_t computed_hash[32],
                                      cv_hash_evidence_t *evidence,
                                      cv_fault_flags_t *faults);

/**
 * @brief Compute predictions hash from array of Q16.16 outputs
 * @param predictions Array of Q16.16 prediction values
 * @param count Number of predictions
 * @param hash_out Output buffer for 32-byte hash
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-INF-002
 */
cv_result_t cv_hash_predictions(const int32_t *predictions,
                                 uint32_t count,
                                 uint8_t hash_out[32],
                                 cv_fault_flags_t *faults);

/**
 * @brief Full inference replay verification (stub)
 * @param inference_config Inference configuration (opaque)
 * @param expected_predictions_hash Expected predictions hash
 * @param result Output replay result structure
 * @param faults Fault flag accumulator
 * @return CV_OK (stub returns not-implemented status)
 * @traceability REQ-INF-005
 */
cv_result_t cv_replay_inference(const void *inference_config,
                                 const uint8_t expected_predictions_hash[32],
                                 cv_replay_stage_result_t *result,
                                 cv_fault_flags_t *faults);
```

### 5.2 Data Types

```c
/* Inference result information */
typedef struct {
    uint8_t bundle_root[32];         /* Attestation root of loaded bundle */
    uint8_t predictions_hash[32];    /* Hash of all predictions */
    uint32_t sample_count;           /* Number of samples processed */
    uint64_t timestamp;              /* Inference timestamp */
} cv_inference_info_t;
```

---

## 6. Test Vectors

### 6.1 Predictions Hash Test Vector

**Input:**
```
sample_count = 2
predictions = [0x00010000, 0x00020000]  /* 1.0, 2.0 in Q16.16 */
```

**Serialized:**
```
[0x02, 0x00, 0x00, 0x00]              /* sample_count LE */
[0x00, 0x00, 0x01, 0x00]              /* predictions[0] LE */
[0x00, 0x00, 0x02, 0x00]              /* predictions[1] LE */
```

**Expected:**
```
H_pred = SHA256("CV:INFERENCE:v1" || serialized)
```

### 6.2 Empty Predictions Test Vector

**Input:**
```
sample_count = 0
predictions = []
```

**Expected:**
```
H_pred = SHA256("CV:INFERENCE:v1" || [0x00, 0x00, 0x00, 0x00])
```

---

## 7. Implementation Mapping

| Requirement | Source File | Function |
|-------------|-------------|----------|
| REQ-INF-001 | `src/verify/inference.c` | `cv_verify_inference_hash()` |
| REQ-INF-002 | `src/verify/inference.c` | `cv_hash_predictions()` |
| REQ-INF-003 | Caller responsibility | N/A |
| REQ-INF-004 | `src/verify/binding.c` | `cv_verify_inference_binding()` |
| REQ-INF-005 | `src/verify/replay.c` | `cv_replay_inference()` |
| REQ-INF-006 | All functions | Error checks |

---

## 8. Traceability Matrix

| Requirement | CV-MATH-001 | CV-STRUCT-001 | Test Case |
|-------------|-------------|---------------|-----------|
| REQ-INF-001 | §7.2 | §5.2 | test_inference_hash_* |
| REQ-INF-002 | §7.3 | §11.1, §12 | test_hash_predictions_* |
| REQ-INF-003 | §7.4 | — | test_canonical_order_* |
| REQ-INF-004 | §7.5 | §6 | test_bundle_binding_* |
| REQ-INF-005 | §11.7 | §8.3 | test_inference_replay_* |
| REQ-INF-006 | §14 | §2 | test_*_null |

---

## 9. Dependencies

| Dependency | Purpose | Status |
|------------|---------|--------|
| certifiable-inference | Full replay | External |
| cv_hash.c | SHA-256 computation | Internal |
| cv_serialize.c | Little-endian serialization | Internal |

---

## 10. Compliance

| Standard | Requirement | How Addressed |
|----------|-------------|---------------|
| DO-178C | Traceability | All requirements traced to math spec |
| DO-178C | Test coverage | Each requirement has test cases |
| IEC 62304 | Risk control | Binding prevents wrong model use |
| ISO 26262 | Determinism | Fixed-point ensures bit-identical outputs |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
