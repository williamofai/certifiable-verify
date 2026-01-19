# SRS-002-TRAINING: Training Proof Verification

**Document ID:** SRS-002-TRAINING  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:**
- **Upstream:** CV-MATH-001 §4 (Training Proof Verification)
- **Structures:** CV-STRUCT-001 §5.4

---

## 1. Purpose

This document specifies the software requirements for verifying training proofs in the certifiable-verify pipeline. Training proof verification ensures that the gradient computations and weight updates during training are cryptographically chained and can be verified for integrity.

---

## 2. Scope

This specification covers:
- Training step hash computation
- Training chain verification
- Weight hash comparison
- Full training replay verification (stub)

---

## 3. Definitions

| Term | Definition |
|------|------------|
| **Training Step** | One forward pass, backward pass, and weight update |
| **Gradient Chain** | Hash chain linking consecutive training steps |
| **Weight Hash** | SHA-256 of serialized model weights at a checkpoint |
| **Training Proof** | The final hash of the gradient chain |

---

## 4. Requirements

### REQ-TRAIN-001: Training Step Hash Computation

**SHALL** compute training step hashes using domain-separated SHA-256.

**Formula:**
```
H_step[t] = SHA256("CV:TRAINING:v1" || H_step[t-1] || epoch[4] || 
                   batch_idx[4] || H_weights[t])
```

Where:
- `H_step[0]` = Initial weights hash (genesis)
- `epoch[4]` = 4-byte little-endian epoch number
- `batch_idx[4]` = 4-byte little-endian batch index
- `H_weights[t]` = Hash of weights after step t

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-TRAIN-001.1 | Previous step hash SHALL be included | Test |
| REQ-TRAIN-001.2 | Epoch SHALL be serialized as 4-byte little-endian | Test |
| REQ-TRAIN-001.3 | Batch index SHALL be serialized as 4-byte little-endian | Test |
| REQ-TRAIN-001.4 | Weights hash SHALL be included | Test |
| REQ-TRAIN-001.5 | Domain tag "CV:TRAINING:v1" SHALL prefix input | Test |

**Rationale:** Chaining prevents tampering with individual training steps.

**Traceability:** CV-MATH-001 §4.2

---

### REQ-TRAIN-002: Training Chain Verification

**SHALL** verify the integrity of the training hash chain.

**Algorithm:**
```
VERIFY_TRAINING_CHAIN(steps[0..n-1], H_final_expected):
    H_prev = steps[0].genesis_hash
    
    FOR t = 0 TO n-1:
        H_computed = SHA256("CV:TRAINING:v1" || H_prev || 
                           steps[t].epoch || steps[t].batch_idx ||
                           steps[t].weights_hash)
        IF H_computed != steps[t].step_hash:
            RETURN (false, t)
        H_prev = H_computed
    
    RETURN (H_prev == H_final_expected, n)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-TRAIN-002.1 | Chain SHALL start from genesis hash | Test |
| REQ-TRAIN-002.2 | Each step SHALL link to previous step | Test |
| REQ-TRAIN-002.3 | First failure index SHALL be recorded | Test |
| REQ-TRAIN-002.4 | Final hash SHALL match expected | Test |
| REQ-TRAIN-002.5 | Verification SHALL be O(n) in chain length | Analysis |

**Rationale:** Chain verification detects any tampering or corruption.

**Traceability:** CV-MATH-001 §4.3

---

### REQ-TRAIN-003: Hash-Only Training Verification

**SHALL** support hash-only verification mode for fast audits.

**Predicate:**
```
VALID_TRAINING_HASH(H_expected) ≡ (H_artifacts == H_expected)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-TRAIN-003.1 | Hash comparison SHALL be constant-time | Test |
| REQ-TRAIN-003.2 | Result SHALL be recorded in cv_hash_evidence_t | Test |
| REQ-TRAIN-003.3 | Mode SHALL skip full chain verification | Test |

**Rationale:** Hash-only mode enables fast routine audits.

**Traceability:** CV-MATH-001 §4.4

---

### REQ-TRAIN-004: Training Replay Verification (Stub)

**SHALL** define interface for full training replay verification.

**Note:** Full implementation requires integration with certifiable-training library.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-TRAIN-004.1 | Interface SHALL accept training configuration | Analysis |
| REQ-TRAIN-004.2 | Interface SHALL accept expected chain hash | Test |
| REQ-TRAIN-004.3 | Stub SHALL return "not implemented" status | Test |
| REQ-TRAIN-004.4 | Stub SHALL NOT crash or cause undefined behavior | Test |

**Rationale:** Interface stability enables future integration.

**Traceability:** CV-MATH-001 §11.4

---

### REQ-TRAIN-005: Error Handling

**SHALL** handle error conditions gracefully.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-TRAIN-005.1 | NULL expected hash SHALL return CV_ERR_NULL | Test |
| REQ-TRAIN-005.2 | NULL result pointer SHALL return CV_ERR_NULL | Test |
| REQ-TRAIN-005.3 | NULL faults pointer SHALL return CV_ERR_NULL | Test |
| REQ-TRAIN-005.4 | Empty chain SHALL be handled gracefully | Test |

**Rationale:** Defensive programming prevents undefined behavior.

**Traceability:** CV-MATH-001 §14

---

## 5. Interface Specification

### 5.1 Functions

```c
/**
 * @brief Verify training proof via hash comparison (hash-only mode)
 * @param expected_hash Expected training chain hash from artifacts
 * @param artifacts_hash Training chain hash from loaded artifacts
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success (check evidence.match for result)
 * @traceability REQ-TRAIN-003
 */
cv_result_t cv_verify_training_hash(const uint8_t expected_hash[32],
                                     const uint8_t artifacts_hash[32],
                                     cv_hash_evidence_t *evidence,
                                     cv_fault_flags_t *faults);

/**
 * @brief Full training replay verification (stub)
 * @param training_config Training configuration (opaque)
 * @param expected_chain_hash Expected final chain hash
 * @param result Output replay result structure
 * @param faults Fault flag accumulator
 * @return CV_OK (stub returns not-implemented status)
 * @traceability REQ-TRAIN-004
 */
cv_result_t cv_replay_training(const void *training_config,
                                const uint8_t expected_chain_hash[32],
                                cv_replay_stage_result_t *result,
                                cv_fault_flags_t *faults);
```

### 5.2 Data Types

```c
/* Training step information (for future full replay) */
typedef struct {
    uint32_t epoch;
    uint32_t batch_idx;
    uint8_t weights_hash[32];
    uint8_t step_hash[32];
} cv_training_step_t;

/* From CV-STRUCT-001 §5.4 */
typedef struct {
    cv_evidence_type_t type;    /* CV_EVIDENCE_CHAIN */
    uint64_t length;
    uint64_t verified;
    uint64_t first_failure;
    bool all_valid;
} cv_chain_evidence_t;
```

---

## 6. Test Vectors

### 6.1 Training Step Hash Test Vector

**Input:**
```
H_prev = [0x00] * 32 (genesis)
epoch = 0
batch_idx = 0
H_weights = SHA256("initial_weights")
```

**Expected:**
```
H_step = SHA256("CV:TRAINING:v1" || 
                [0x00]*32 ||           /* H_prev */
                [0x00, 0x00, 0x00, 0x00] ||  /* epoch LE */
                [0x00, 0x00, 0x00, 0x00] ||  /* batch_idx LE */
                H_weights)
```

### 6.2 Chain Verification Test Vector

**Two-step chain:**
```
genesis = [0x00] * 32
H_w0 = SHA256("weights_0")
H_w1 = SHA256("weights_1")

step_0 = SHA256("CV:TRAINING:v1" || genesis || [0,0,0,0] || [0,0,0,0] || H_w0)
step_1 = SHA256("CV:TRAINING:v1" || step_0 || [0,0,0,0] || [1,0,0,0] || H_w1)

Expected final: step_1
```

---

## 7. Implementation Mapping

| Requirement | Source File | Function |
|-------------|-------------|----------|
| REQ-TRAIN-001 | N/A (certifiable-training) | — |
| REQ-TRAIN-002 | N/A (certifiable-training) | — |
| REQ-TRAIN-003 | `src/verify/training.c` | `cv_verify_training_hash()` |
| REQ-TRAIN-004 | `src/verify/replay.c` | `cv_replay_training()` |
| REQ-TRAIN-005 | All functions | Error checks |

---

## 8. Traceability Matrix

| Requirement | CV-MATH-001 | CV-STRUCT-001 | Test Case |
|-------------|-------------|---------------|-----------|
| REQ-TRAIN-001 | §4.2 | §11.1 | (certifiable-training) |
| REQ-TRAIN-002 | §4.3 | §5.4 | (certifiable-training) |
| REQ-TRAIN-003 | §4.4 | §5.2 | test_training_hash_* |
| REQ-TRAIN-004 | §11.4 | §8.3 | test_training_replay_* |
| REQ-TRAIN-005 | §14 | §2 | test_*_null |

---

## 9. Dependencies

| Dependency | Purpose | Status |
|------------|---------|--------|
| certifiable-training | Full chain verification | External |
| certifiable-training | Full replay | External |
| cv_hash.c | SHA-256 computation | Internal |

---

## 10. Compliance

| Standard | Requirement | How Addressed |
|----------|-------------|---------------|
| DO-178C | Traceability | All requirements traced to math spec |
| DO-178C | Test coverage | Each requirement has test cases |
| IEC 62304 | Risk control | Error handling prevents undefined behavior |
| ISO 26262 | Determinism | Hash chain ensures reproducibility |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
