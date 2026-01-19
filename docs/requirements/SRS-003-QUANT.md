# SRS-003-QUANT: Quantization Certificate Verification

**Document ID:** SRS-003-QUANT  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:**
- **Upstream:** CV-MATH-001 §5 (Quantization Certificate Verification)
- **Structures:** CV-STRUCT-001 §5.2, §5.3

---

## 1. Purpose

This document specifies the software requirements for verifying quantization certificates in the certifiable-verify pipeline. Quantization certificate verification ensures that the FP32→Q16.16 conversion was performed correctly with bounded error.

---

## 2. Scope

This specification covers:
- Quantization certificate hash verification
- Error bound verification
- Layer-by-layer error tracking
- Full quantization replay verification (stub)

---

## 3. Definitions

| Term | Definition |
|------|------------|
| **Quantization** | Conversion from FP32 to Q16.16 fixed-point |
| **Certificate** | Cryptographic proof of quantization correctness |
| **Error Bound** | Maximum deviation between FP32 and Q16.16 values |
| **RNE** | Round-to-Nearest-Even rounding mode |

---

## 4. Requirements

### REQ-QUANT-001: Certificate Hash Verification

**SHALL** verify quantization certificate hash matches expected value.

**Predicate:**
```
VALID_QUANT_HASH(H_expected) ≡ (H_certificate == H_expected)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-QUANT-001.1 | Hash comparison SHALL be constant-time | Test |
| REQ-QUANT-001.2 | Result SHALL be recorded in cv_hash_evidence_t | Test |
| REQ-QUANT-001.3 | Both expected and computed hashes SHALL be preserved | Test |

**Rationale:** Hash verification proves certificate integrity.

**Traceability:** CV-MATH-001 §5.2

---

### REQ-QUANT-002: Certificate Structure Verification

**SHALL** verify certificate contains required fields.

**Required Fields:**
- `version`: Certificate format version
- `model_hash`: Hash of FP32 model
- `quant_hash`: Hash of Q16.16 model
- `layer_count`: Number of layers quantized
- `max_error`: Maximum observed error (Q16.16)
- `mean_error`: Mean observed error (Q16.16)
- `timestamp`: Quantization timestamp

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-QUANT-002.1 | Version field SHALL be present and valid | Test |
| REQ-QUANT-002.2 | Model hash SHALL be 32 bytes | Test |
| REQ-QUANT-002.3 | Quant hash SHALL be 32 bytes | Test |
| REQ-QUANT-002.4 | Layer count SHALL be > 0 | Test |
| REQ-QUANT-002.5 | Timestamp SHALL be valid Unix time | Test |

**Rationale:** Structure validation ensures certificate completeness.

**Traceability:** CV-MATH-001 §5.3

---

### REQ-QUANT-003: Error Bound Verification

**SHALL** verify quantization error is within acceptable bounds.

**Predicate:**
```
VALID_ERROR_BOUNDS(cert, threshold) ≡ (cert.max_error <= threshold)
```

**Default Threshold:** 1 LSB (0x00000001 in Q16.16 = ~1.53e-5)

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-QUANT-003.1 | Max error SHALL be checked against threshold | Test |
| REQ-QUANT-003.2 | Error values SHALL be in Q16.16 format | Test |
| REQ-QUANT-003.3 | Bound violation SHALL be recorded in cv_bound_evidence_t | Test |
| REQ-QUANT-003.4 | Both value and bounds SHALL be preserved in evidence | Test |

**Rationale:** Error bounds ensure quantization doesn't degrade model quality.

**Traceability:** CV-MATH-001 §5.4

---

### REQ-QUANT-004: Layer-by-Layer Error Tracking

**SHALL** support per-layer error verification when available.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-QUANT-004.1 | Per-layer errors SHALL be verifiable if present | Test |
| REQ-QUANT-004.2 | Missing per-layer data SHALL not cause failure | Test |
| REQ-QUANT-004.3 | Layer count SHALL match certificate | Test |

**Rationale:** Per-layer tracking enables debugging of problematic layers.

**Traceability:** CV-MATH-001 §5.5

---

### REQ-QUANT-005: Quantization Replay Verification (Stub)

**SHALL** define interface for full quantization replay.

**Note:** Full implementation requires integration with certifiable-quant library.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-QUANT-005.1 | Interface SHALL accept quantization configuration | Analysis |
| REQ-QUANT-005.2 | Interface SHALL accept expected output hash | Test |
| REQ-QUANT-005.3 | Stub SHALL return "not implemented" status | Test |
| REQ-QUANT-005.4 | Stub SHALL NOT crash or cause undefined behavior | Test |

**Rationale:** Interface stability enables future integration.

**Traceability:** CV-MATH-001 §11.5

---

### REQ-QUANT-006: Error Handling

**SHALL** handle error conditions gracefully.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-QUANT-006.1 | NULL expected hash SHALL return CV_ERR_NULL | Test |
| REQ-QUANT-006.2 | NULL result pointer SHALL return CV_ERR_NULL | Test |
| REQ-QUANT-006.3 | NULL faults pointer SHALL return CV_ERR_NULL | Test |
| REQ-QUANT-006.4 | Invalid certificate SHALL return CV_ERR_INVALID | Test |

**Rationale:** Defensive programming prevents undefined behavior.

**Traceability:** CV-MATH-001 §14

---

## 5. Interface Specification

### 5.1 Functions

```c
/**
 * @brief Verify quantization certificate hash (hash-only mode)
 * @param expected_hash Expected certificate hash from artifacts
 * @param artifacts_hash Certificate hash from loaded artifacts
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success (check evidence.match for result)
 * @traceability REQ-QUANT-001
 */
cv_result_t cv_verify_quant_hash(const uint8_t expected_hash[32],
                                  const uint8_t artifacts_hash[32],
                                  cv_hash_evidence_t *evidence,
                                  cv_fault_flags_t *faults);

/**
 * @brief Verify quantization error bounds
 * @param max_error Maximum error from certificate (Q16.16)
 * @param threshold Error threshold (Q16.16)
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success (check evidence.within for result)
 * @traceability REQ-QUANT-003
 */
cv_result_t cv_verify_quant_bounds(int32_t max_error,
                                    int32_t threshold,
                                    cv_bound_evidence_t *evidence,
                                    cv_fault_flags_t *faults);

/**
 * @brief Full quantization replay verification (stub)
 * @param quant_config Quantization configuration (opaque)
 * @param expected_output_hash Expected output hash
 * @param result Output replay result structure
 * @param faults Fault flag accumulator
 * @return CV_OK (stub returns not-implemented status)
 * @traceability REQ-QUANT-005
 */
cv_result_t cv_replay_quant(const void *quant_config,
                             const uint8_t expected_output_hash[32],
                             cv_replay_stage_result_t *result,
                             cv_fault_flags_t *faults);
```

### 5.2 Data Types

```c
/* Quantization certificate (parsed) */
typedef struct {
    uint32_t version;
    uint8_t model_hash[32];      /* FP32 model hash */
    uint8_t quant_hash[32];      /* Q16.16 model hash */
    uint32_t layer_count;
    int32_t max_error;           /* Q16.16 */
    int32_t mean_error;          /* Q16.16 */
    uint64_t timestamp;
} cv_quant_cert_t;

/* From CV-STRUCT-001 §5.3 */
typedef struct {
    cv_evidence_type_t type;    /* CV_EVIDENCE_BOUND */
    int32_t value;
    int32_t min;
    int32_t max;
    bool within;
} cv_bound_evidence_t;
```

---

## 6. Test Vectors

### 6.1 Error Bound Test Vectors

**Within bounds:**
```
max_error = 0x00000001 (1 LSB)
threshold = 0x00000002 (2 LSB)
Expected: within = true
```

**Exactly at bound:**
```
max_error = 0x00000002
threshold = 0x00000002
Expected: within = true (inclusive)
```

**Exceeds bound:**
```
max_error = 0x00000003
threshold = 0x00000002
Expected: within = false
```

### 6.2 Certificate Hash Test Vector

**Input:**
```
Certificate with known content
```

**Expected:**
```
H_cert = SHA256("CV:QUANT:v1" || serialized_certificate)
```

---

## 7. Implementation Mapping

| Requirement | Source File | Function |
|-------------|-------------|----------|
| REQ-QUANT-001 | `src/verify/quant.c` | `cv_verify_quant_hash()` |
| REQ-QUANT-002 | `src/verify/quant.c` | `cv_verify_quant_structure()` |
| REQ-QUANT-003 | `src/verify/quant.c` | `cv_verify_quant_bounds()` |
| REQ-QUANT-004 | `src/verify/quant.c` | `cv_verify_quant_layers()` |
| REQ-QUANT-005 | `src/verify/replay.c` | `cv_replay_quant()` |
| REQ-QUANT-006 | All functions | Error checks |

---

## 8. Traceability Matrix

| Requirement | CV-MATH-001 | CV-STRUCT-001 | Test Case |
|-------------|-------------|---------------|-----------|
| REQ-QUANT-001 | §5.2 | §5.2 | test_quant_hash_* |
| REQ-QUANT-002 | §5.3 | — | test_quant_structure_* |
| REQ-QUANT-003 | §5.4 | §5.3 | test_quant_bounds_* |
| REQ-QUANT-004 | §5.5 | — | test_quant_layers_* |
| REQ-QUANT-005 | §11.5 | §8.3 | test_quant_replay_* |
| REQ-QUANT-006 | §14 | §2 | test_*_null |

---

## 9. Dependencies

| Dependency | Purpose | Status |
|------------|---------|--------|
| certifiable-quant | Full replay | External |
| cv_hash.c | SHA-256 computation | Internal |

---

## 10. Compliance

| Standard | Requirement | How Addressed |
|----------|-------------|---------------|
| DO-178C | Traceability | All requirements traced to math spec |
| DO-178C | Test coverage | Each requirement has test cases |
| IEC 62304 | Risk control | Error bounds prevent quality degradation |
| ISO 26262 | Determinism | RNE rounding ensures reproducibility |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
