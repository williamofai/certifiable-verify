# SRS-007-BINDING: Cross-Artifact Binding Verification

**Document ID:** SRS-007-BINDING  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:**
- **Upstream:** CV-MATH-001 §9 (Cross-Artifact Binding)
- **Structures:** CV-STRUCT-001 §6

---

## 1. Purpose

This document specifies the software requirements for verifying cross-artifact bindings in the certifiable-verify pipeline. Binding verification ensures that all pipeline stages are correctly linked, forming a complete provenance chain from data to deployed model.

---

## 2. Scope

This specification covers:
- Inter-stage hash binding verification
- Provenance chain validation
- Binding evidence collection
- Complete provenance graph verification

---

## 3. Definitions

| Term | Definition |
|------|------------|
| **Binding** | Cryptographic link between two pipeline artifacts |
| **Provenance** | Complete chain of custody from data to deployment |
| **Forward Binding** | Hash of output embedded in next stage's input |
| **Back-reference** | Reference to previous stage stored in current stage |

---

## 4. Requirements

### REQ-BIND-001: Data→Training Binding

**SHALL** verify training artifacts reference correct data Merkle root.

**Predicate:**
```
VALID_DATA_TRAINING_BINDING ≡ 
    (training.data_merkle_root == data.merkle_root)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BIND-001.1 | Training artifacts SHALL contain data_merkle_root field | Test |
| REQ-BIND-001.2 | Field SHALL match computed data Merkle root | Test |
| REQ-BIND-001.3 | Mismatch SHALL be recorded in binding evidence | Test |

**Rationale:** Ensures training used the claimed dataset.

**Traceability:** CV-MATH-001 §9.2

---

### REQ-BIND-002: Training→Quant Binding

**SHALL** verify quantization certificate references correct training weights.

**Predicate:**
```
VALID_TRAINING_QUANT_BINDING ≡ 
    (quant.model_hash == training.final_weights_hash)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BIND-002.1 | Quant certificate SHALL contain model_hash field | Test |
| REQ-BIND-002.2 | Field SHALL match training final weights hash | Test |
| REQ-BIND-002.3 | Mismatch SHALL be recorded in binding evidence | Test |

**Rationale:** Ensures quantization used the correct trained model.

**Traceability:** CV-MATH-001 §9.3

---

### REQ-BIND-003: Quant→Deploy Binding

**SHALL** verify bundle contains correct quantization certificate.

**Predicate:**
```
VALID_QUANT_DEPLOY_BINDING ≡ 
    (deploy.certificate_hash == quant.certificate_hash)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BIND-003.1 | Bundle SHALL contain certificate_hash in manifest | Test |
| REQ-BIND-003.2 | Hash SHALL match quantization certificate hash | Test |
| REQ-BIND-003.3 | Mismatch SHALL be recorded in binding evidence | Test |

**Rationale:** Ensures bundle contains the claimed quantized model.

**Traceability:** CV-MATH-001 §9.4

---

### REQ-BIND-004: Deploy→Inference Binding

**SHALL** verify inference used correct deployment bundle.

**Predicate:**
```
VALID_DEPLOY_INFERENCE_BINDING ≡ 
    (inference.bundle_root == deploy.attestation_root)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BIND-004.1 | Inference artifacts SHALL contain bundle_root field | Test |
| REQ-BIND-004.2 | Field SHALL match deploy attestation root | Test |
| REQ-BIND-004.3 | Mismatch SHALL be recorded in binding evidence | Test |

**Rationale:** Ensures inference ran with the claimed model version.

**Traceability:** CV-MATH-001 §9.5

---

### REQ-BIND-005: Inference→Monitor Binding

**SHALL** verify monitor observed correct inference outputs.

**Predicate:**
```
VALID_INFERENCE_MONITOR_BINDING ≡ 
    (monitor.predictions_hash == inference.predictions_hash)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BIND-005.1 | Monitor ledger SHALL reference predictions_hash | Test |
| REQ-BIND-005.2 | Hash SHALL match inference predictions hash | Test |
| REQ-BIND-005.3 | Mismatch SHALL be recorded in binding evidence | Test |

**Rationale:** Ensures monitor observed the claimed inference outputs.

**Traceability:** CV-MATH-001 §9.6

---

### REQ-BIND-006: Deploy→Monitor Binding

**SHALL** verify monitor is bound to correct bundle.

**Predicate:**
```
VALID_DEPLOY_MONITOR_BINDING ≡ 
    (monitor.genesis.bundle_root == deploy.attestation_root)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BIND-006.1 | Monitor genesis SHALL contain bundle_root | Test |
| REQ-BIND-006.2 | Root SHALL match deploy attestation root | Test |
| REQ-BIND-006.3 | Mismatch SHALL be recorded in binding evidence | Test |

**Rationale:** Ensures monitor was configured for the deployed model.

**Traceability:** CV-MATH-001 §9.7

---

### REQ-BIND-007: Complete Provenance Verification

**SHALL** verify all six bindings form a complete provenance chain.

**Predicate:**
```
VALID_PROVENANCE ≡ 
    VALID_DATA_TRAINING_BINDING ∧
    VALID_TRAINING_QUANT_BINDING ∧
    VALID_QUANT_DEPLOY_BINDING ∧
    VALID_DEPLOY_INFERENCE_BINDING ∧
    VALID_INFERENCE_MONITOR_BINDING ∧
    VALID_DEPLOY_MONITOR_BINDING
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BIND-007.1 | All six bindings SHALL be verified | Test |
| REQ-BIND-007.2 | All bindings SHALL pass for pipeline_valid | Test |
| REQ-BIND-007.3 | Failed binding count SHALL be recorded | Test |
| REQ-BIND-007.4 | Each binding evidence SHALL be preserved | Test |

**Rationale:** Complete provenance proves end-to-end integrity.

**Traceability:** CV-MATH-001 §9.8

---

### REQ-BIND-008: Error Handling

**SHALL** handle error conditions gracefully.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BIND-008.1 | NULL artifacts SHALL return CV_ERR_NULL | Test |
| REQ-BIND-008.2 | Missing binding field SHALL return CV_ERR_INVALID | Test |
| REQ-BIND-008.3 | NULL result pointer SHALL return CV_ERR_NULL | Test |
| REQ-BIND-008.4 | NULL faults pointer SHALL return CV_ERR_NULL | Test |

**Rationale:** Defensive programming prevents undefined behavior.

**Traceability:** CV-MATH-001 §14

---

## 5. Interface Specification

### 5.1 Functions

```c
/**
 * @brief Verify single binding between two stages
 * @param from Source stage name (e.g., "data")
 * @param to Target stage name (e.g., "training")
 * @param field Field name being verified
 * @param expected Expected hash value
 * @param actual Actual hash value from artifacts
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-BIND-001 through REQ-BIND-006
 */
cv_result_t cv_verify_binding(const char *from,
                               const char *to,
                               const char *field,
                               const uint8_t expected[32],
                               const uint8_t actual[32],
                               cv_binding_evidence_t *evidence,
                               cv_fault_flags_t *faults);

/**
 * @brief Verify all bindings in pipeline
 * @param artifacts Loaded pipeline artifacts
 * @param bindings Output array of binding evidence (CV_BINDING_COUNT)
 * @param bindings_passed Output count of valid bindings
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-BIND-007
 */
cv_result_t cv_verify_all_bindings(const cv_artifacts_t *artifacts,
                                    cv_binding_evidence_t bindings[CV_BINDING_COUNT],
                                    uint32_t *bindings_passed,
                                    cv_fault_flags_t *faults);
```

### 5.2 Data Types

```c
/* From CV-STRUCT-001 §6.1 */
typedef struct {
    const char *from;           /* Source artifact (e.g., "data") */
    const char *to;             /* Target artifact (e.g., "training") */
    const char *field;          /* Field name (e.g., "merkle_root") */
    uint8_t expected[32];       /* Hash in target artifact */
    uint8_t actual[32];         /* Hash computed from source */
    bool valid;                 /* true iff expected == actual */
} cv_binding_evidence_t;

/* From CV-STRUCT-001 §6.2 */
#define CV_BINDING_COUNT 6
```

### 5.3 Binding Definitions

```c
/* Binding index constants */
#define CV_BINDING_DATA_TRAINING      0
#define CV_BINDING_TRAINING_QUANT     1
#define CV_BINDING_QUANT_DEPLOY       2
#define CV_BINDING_DEPLOY_INFERENCE   3
#define CV_BINDING_INFERENCE_MONITOR  4
#define CV_BINDING_DEPLOY_MONITOR     5
```

---

## 6. Binding Summary Table

| Index | From | To | Field | Description |
|-------|------|----|-------|-------------|
| 0 | data | training | `data_merkle_root` | Training used this data |
| 1 | training | quant | `model_hash` | Quant used these weights |
| 2 | quant | deploy | `certificate_hash` | Bundle contains this cert |
| 3 | deploy | inference | `bundle_root` | Inference loaded this bundle |
| 4 | inference | monitor | `predictions_hash` | Monitor observed these outputs |
| 5 | deploy | monitor | `bundle_root` | Monitor bound to this bundle |

---

## 7. Test Vectors

### 7.1 Valid Binding Test Vector

**Input:**
```
expected = [0x01, 0x02, ...] (32 bytes)
actual = [0x01, 0x02, ...] (32 bytes, identical)
```

**Expected:**
```
evidence.valid = true
evidence.expected == evidence.actual
```

### 7.2 Invalid Binding Test Vector

**Input:**
```
expected = [0x01] * 32
actual = [0x02] * 32
```

**Expected:**
```
evidence.valid = false
evidence.expected != evidence.actual
```

### 7.3 Complete Provenance Test

**Input:** Valid artifacts with all bindings correct

**Expected:**
```
bindings_passed = 6
All bindings[i].valid = true
```

---

## 8. Implementation Mapping

| Requirement | Source File | Function |
|-------------|-------------|----------|
| REQ-BIND-001 | `src/verify/binding.c` | `cv_verify_data_training_binding()` |
| REQ-BIND-002 | `src/verify/binding.c` | `cv_verify_training_quant_binding()` |
| REQ-BIND-003 | `src/verify/binding.c` | `cv_verify_quant_deploy_binding()` |
| REQ-BIND-004 | `src/verify/binding.c` | `cv_verify_deploy_inference_binding()` |
| REQ-BIND-005 | `src/verify/binding.c` | `cv_verify_inference_monitor_binding()` |
| REQ-BIND-006 | `src/verify/binding.c` | `cv_verify_deploy_monitor_binding()` |
| REQ-BIND-007 | `src/verify/binding.c` | `cv_verify_all_bindings()` |
| REQ-BIND-008 | All functions | Error checks |

---

## 9. Traceability Matrix

| Requirement | CV-MATH-001 | CV-STRUCT-001 | Test Case |
|-------------|-------------|---------------|-----------|
| REQ-BIND-001 | §9.2 | §6 | test_data_training_binding_* |
| REQ-BIND-002 | §9.3 | §6 | test_training_quant_binding_* |
| REQ-BIND-003 | §9.4 | §6 | test_quant_deploy_binding_* |
| REQ-BIND-004 | §9.5 | §6 | test_deploy_inference_binding_* |
| REQ-BIND-005 | §9.6 | §6 | test_inference_monitor_binding_* |
| REQ-BIND-006 | §9.7 | §6 | test_deploy_monitor_binding_* |
| REQ-BIND-007 | §9.8 | §6, §7 | test_all_bindings_* |
| REQ-BIND-008 | §14 | §2 | test_*_null, test_*_error |

---

## 10. Provenance Graph

```
                    ┌─────────────────────────────────────────────┐
                    │           COMPLETE PROVENANCE               │
                    └─────────────────────────────────────────────┘
                                        │
        ┌───────────────────────────────┼───────────────────────────────┐
        │                               │                               │
        ▼                               ▼                               ▼
   ┌─────────┐                    ┌──────────┐                    ┌──────────┐
   │  DATA   │──────────────────▶│ TRAINING │──────────────────▶│  QUANT   │
   │ M_data  │  data_merkle_root │ H_train  │    model_hash     │  H_cert  │
   └─────────┘                    └──────────┘                    └──────────┘
                                                                       │
                                                              certificate_hash
                                                                       │
                                                                       ▼
   ┌─────────┐                    ┌──────────┐                    ┌──────────┐
   │ MONITOR │◀──────────────────│INFERENCE │◀───────────────────│  DEPLOY  │
   │   L_n   │  predictions_hash │  H_pred  │    bundle_root     │    R     │
   └─────────┘                    └──────────┘                    └──────────┘
        ▲                                                              │
        │                         bundle_root                          │
        └──────────────────────────────────────────────────────────────┘
```

---

## 11. Compliance

| Standard | Requirement | How Addressed |
|----------|-------------|---------------|
| DO-178C | Traceability | All requirements traced to math spec |
| DO-178C | Test coverage | Each requirement has test cases |
| IEC 62304 | Risk control | Binding prevents artifact substitution |
| ISO 26262 | Determinism | Hash comparison ensures reproducibility |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
