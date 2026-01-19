# SRS-001-PROVENANCE: Data Provenance Verification

**Document ID:** SRS-001-PROVENANCE  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:**
- **Upstream:** CV-MATH-001 §3 (Data Provenance Verification)
- **Structures:** CV-STRUCT-001 §5.2, §9

---

## 1. Purpose

This document specifies the software requirements for verifying data provenance in the certifiable-verify pipeline. Data provenance verification ensures that the training data used to produce a model is cryptographically bound to the model's artifacts through Merkle tree commitments.

---

## 2. Scope

This specification covers:
- Batch hash computation
- Merkle tree construction and verification
- Data Merkle root comparison
- Full data replay verification

---

## 3. Definitions

| Term | Definition |
|------|------------|
| **Batch** | A collection of training samples processed together |
| **Merkle Root** | The root hash of a binary Merkle tree over batch hashes |
| **Provenance** | Cryptographic proof that specific data produced specific outputs |
| **Canonical Order** | Batches ordered by (epoch ASC, batch_idx ASC) |

---

## 4. Requirements

### REQ-PROV-001: Batch Hash Computation

**SHALL** compute batch hashes using domain-separated SHA-256.

**Formula:**
```
H_batch = SHA256("CV:BATCH:v1" || epoch[4] || batch_idx[4] || 
                 sample_count[4] || samples)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-PROV-001.1 | Epoch SHALL be serialized as 4-byte little-endian | Test |
| REQ-PROV-001.2 | Batch index SHALL be serialized as 4-byte little-endian | Test |
| REQ-PROV-001.3 | Sample count SHALL be serialized as 4-byte little-endian | Test |
| REQ-PROV-001.4 | Samples SHALL be included as raw bytes | Test |
| REQ-PROV-001.5 | Domain tag "CV:BATCH:v1" SHALL prefix the hash input | Test |

**Rationale:** Domain separation prevents cross-protocol hash collisions.

**Traceability:** CV-MATH-001 §3.2

---

### REQ-PROV-002: Merkle Tree Construction

**SHALL** construct a binary Merkle tree over batch hashes.

**Algorithm:**
```
MERKLE_ROOT(hashes[0..n-1]):
    IF n == 0: RETURN zeros[32]
    IF n == 1: RETURN SHA256("CV:LEAF:v1" || hashes[0])
    
    /* Pad to power of 2 */
    m = next_power_of_2(n)
    FOR i = n TO m-1:
        hashes[i] = zeros[32]
    
    /* Build tree bottom-up */
    WHILE m > 1:
        FOR i = 0 TO m/2 - 1:
            hashes[i] = SHA256("CV:MERKLE:v1" || hashes[2i] || hashes[2i+1])
        m = m / 2
    
    RETURN hashes[0]
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-PROV-002.1 | Empty input SHALL return 32 zero bytes | Test |
| REQ-PROV-002.2 | Single leaf SHALL use "CV:LEAF:v1" domain tag | Test |
| REQ-PROV-002.3 | Internal nodes SHALL use "CV:MERKLE:v1" domain tag | Test |
| REQ-PROV-002.4 | Tree SHALL be padded to power of 2 with zero hashes | Test |
| REQ-PROV-002.5 | Left child SHALL precede right child in concatenation | Test |

**Rationale:** Deterministic tree construction ensures identical roots across platforms.

**Traceability:** CV-MATH-001 §3.3

---

### REQ-PROV-003: Merkle Root Verification

**SHALL** verify that the computed Merkle root matches the expected root from artifacts.

**Predicate:**
```
VALID_DATA(M_expected) ≡ (M_computed == M_expected)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-PROV-003.1 | Comparison SHALL be constant-time (32-byte memcmp) | Test |
| REQ-PROV-003.2 | Match result SHALL be recorded in cv_hash_evidence_t | Test |
| REQ-PROV-003.3 | Both expected and computed hashes SHALL be preserved | Test |

**Rationale:** Preserving both hashes enables debugging of mismatches.

**Traceability:** CV-MATH-001 §3.4

---

### REQ-PROV-004: Canonical Batch Ordering

**SHALL** process batches in canonical order for deterministic results.

**Order:** `(epoch ASC, batch_idx ASC)`

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-PROV-004.1 | Batches with lower epoch SHALL be processed first | Test |
| REQ-PROV-004.2 | Within same epoch, lower batch_idx SHALL be processed first | Test |
| REQ-PROV-004.3 | Ordering violation SHALL be detectable | Analysis |

**Rationale:** Deterministic ordering ensures bit-identical Merkle roots.

**Traceability:** CV-MATH-001 §3.1

---

### REQ-PROV-005: Data Replay Verification

**SHALL** support full data replay to recompute Merkle root from raw batches.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-PROV-005.1 | Replay SHALL accept array of cv_batch_info_t | Test |
| REQ-PROV-005.2 | Replay SHALL compute hash for each batch | Test |
| REQ-PROV-005.3 | Replay SHALL compute Merkle root from batch hashes | Test |
| REQ-PROV-005.4 | Replay SHALL compare against expected root | Test |
| REQ-PROV-005.5 | Replay SHALL record steps_executed count | Test |
| REQ-PROV-005.6 | Replay SHALL be deterministic (same input → same output) | Test |

**Rationale:** Full replay is the "WOW moment" for certification audits.

**Traceability:** CV-MATH-001 §11.3

---

### REQ-PROV-006: Error Handling

**SHALL** handle error conditions gracefully.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-PROV-006.1 | NULL batches pointer SHALL return CV_ERR_NULL | Test |
| REQ-PROV-006.2 | Zero batch count SHALL return CV_ERR_NULL | Test |
| REQ-PROV-006.3 | NULL expected root SHALL return CV_ERR_NULL | Test |
| REQ-PROV-006.4 | NULL result pointer SHALL return CV_ERR_NULL | Test |
| REQ-PROV-006.5 | NULL faults pointer SHALL return CV_ERR_NULL | Test |
| REQ-PROV-006.6 | Batch count > 65536 SHALL return CV_ERR_OVERFLOW | Test |

**Rationale:** Defensive programming prevents undefined behavior.

**Traceability:** CV-MATH-001 §14

---

## 5. Interface Specification

### 5.1 Functions

```c
/**
 * @brief Compute hash of a single batch
 * @param epoch Training epoch (0-indexed)
 * @param batch_idx Batch index within epoch
 * @param sample_count Number of samples in batch
 * @param samples Raw sample data
 * @param samples_len Length of samples buffer
 * @param hash_out Output buffer for 32-byte hash
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-PROV-001
 */
cv_result_t cv_hash_batch(uint32_t epoch,
                          uint32_t batch_idx,
                          uint32_t sample_count,
                          const uint8_t *samples,
                          size_t samples_len,
                          uint8_t hash_out[32],
                          cv_fault_flags_t *faults);

/**
 * @brief Compute Merkle root from array of hashes
 * @param hashes Array of 32-byte hashes
 * @param count Number of hashes
 * @param root_out Output buffer for 32-byte root
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-PROV-002
 */
cv_result_t cv_merkle_root(const uint8_t (*hashes)[32],
                           uint32_t count,
                           uint8_t root_out[32],
                           cv_fault_flags_t *faults);

/**
 * @brief Verify data provenance via Merkle root comparison
 * @param batches Array of batch information
 * @param batch_count Number of batches
 * @param expected_root Expected Merkle root from artifacts
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success (check evidence.match for result)
 * @traceability REQ-PROV-003, REQ-PROV-005
 */
cv_result_t cv_verify_data(const cv_batch_info_t *batches,
                           uint32_t batch_count,
                           const uint8_t expected_root[32],
                           cv_hash_evidence_t *evidence,
                           cv_fault_flags_t *faults);
```

### 5.2 Data Types

```c
/* From CV-STRUCT-001 §9 */
typedef struct {
    uint32_t epoch;
    uint32_t batch_idx;
    uint32_t sample_count;
    const uint8_t *samples;
    size_t samples_len;
} cv_batch_info_t;

/* From CV-STRUCT-001 §5.2 */
typedef struct {
    cv_evidence_type_t type;    /* CV_EVIDENCE_HASH */
    uint8_t expected[32];
    uint8_t computed[32];
    bool match;
} cv_hash_evidence_t;
```

---

## 6. Test Vectors

### 6.1 Batch Hash Test Vector

**Input:**
```
epoch = 0
batch_idx = 0
sample_count = 1
samples = [0x00, 0x01, 0x02, 0x03]
```

**Expected Hash:**
```
SHA256("CV:BATCH:v1" || 
       [0x00, 0x00, 0x00, 0x00] ||  /* epoch LE */
       [0x00, 0x00, 0x00, 0x00] ||  /* batch_idx LE */
       [0x01, 0x00, 0x00, 0x00] ||  /* sample_count LE */
       [0x00, 0x01, 0x02, 0x03])    /* samples */
```

### 6.2 Merkle Root Test Vectors

**Single Leaf:**
```
Input: [H1]
Output: SHA256("CV:LEAF:v1" || H1)
```

**Two Leaves:**
```
Input: [H1, H2]
L1 = SHA256("CV:LEAF:v1" || H1)
L2 = SHA256("CV:LEAF:v1" || H2)
Output: SHA256("CV:MERKLE:v1" || L1 || L2)
```

**Three Leaves (padded to 4):**
```
Input: [H1, H2, H3]
L1 = SHA256("CV:LEAF:v1" || H1)
L2 = SHA256("CV:LEAF:v1" || H2)
L3 = SHA256("CV:LEAF:v1" || H3)
L4 = SHA256("CV:LEAF:v1" || zeros[32])
N1 = SHA256("CV:MERKLE:v1" || L1 || L2)
N2 = SHA256("CV:MERKLE:v1" || L3 || L4)
Output: SHA256("CV:MERKLE:v1" || N1 || N2)
```

---

## 7. Implementation Mapping

| Requirement | Source File | Function |
|-------------|-------------|----------|
| REQ-PROV-001 | `src/verify/provenance.c` | `cv_hash_batch()` |
| REQ-PROV-002 | `src/cv_hash.c` | `cv_merkle_root()` |
| REQ-PROV-003 | `src/verify/provenance.c` | `cv_verify_data()` |
| REQ-PROV-004 | Caller responsibility | N/A |
| REQ-PROV-005 | `src/verify/replay.c` | `cv_replay_data()` |
| REQ-PROV-006 | All functions | Error checks |

---

## 8. Traceability Matrix

| Requirement | CV-MATH-001 | CV-STRUCT-001 | Test Case |
|-------------|-------------|---------------|-----------|
| REQ-PROV-001 | §3.2 | §9, §11.1 | test_batch_hash_* |
| REQ-PROV-002 | §3.3 | §11.1 | test_merkle_* |
| REQ-PROV-003 | §3.4 | §5.2 | test_verify_data_* |
| REQ-PROV-004 | §3.1 | §9.2 | test_canonical_order |
| REQ-PROV-005 | §11.3 | §8 | test_data_replay_* |
| REQ-PROV-006 | §14 | §2 | test_*_null, test_*_error |

---

## 9. Compliance

| Standard | Requirement | How Addressed |
|----------|-------------|---------------|
| DO-178C | Traceability | All requirements traced to math spec |
| DO-178C | Test coverage | Each requirement has test cases |
| IEC 62304 | Risk control | Error handling prevents undefined behavior |
| ISO 26262 | Determinism | Canonical ordering ensures reproducibility |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
