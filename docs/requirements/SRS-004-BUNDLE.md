# SRS-004-BUNDLE: Bundle Attestation Verification

**Document ID:** SRS-004-BUNDLE  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:**
- **Upstream:** CV-MATH-001 §6 (Bundle Attestation Verification)
- **Structures:** CV-STRUCT-001 §5.2

---

## 1. Purpose

This document specifies the software requirements for verifying bundle attestations in the certifiable-verify pipeline. Bundle attestation verification ensures that deployment bundles are correctly constructed with valid Merkle trees binding all components.

---

## 2. Scope

This specification covers:
- Attestation root verification
- Manifest hash verification
- Component hash verification
- Bundle integrity verification
- Full deploy replay verification (stub)

---

## 3. Definitions

| Term | Definition |
|------|------------|
| **Bundle** | CBF v1 container with model, certificate, and metadata |
| **Attestation** | Merkle tree root binding all bundle components |
| **Manifest** | JCS-canonicalized JSON describing bundle contents |
| **Component** | Individual file within the bundle (weights, cert, etc.) |

---

## 4. Requirements

### REQ-BUNDLE-001: Attestation Root Verification

**SHALL** verify attestation root matches expected value from artifacts.

**Predicate:**
```
VALID_ATTESTATION(R_expected) ≡ (R_computed == R_expected)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BUNDLE-001.1 | Root comparison SHALL be constant-time | Test |
| REQ-BUNDLE-001.2 | Result SHALL be recorded in cv_hash_evidence_t | Test |
| REQ-BUNDLE-001.3 | Both expected and computed roots SHALL be preserved | Test |

**Rationale:** Attestation root is the primary bundle integrity proof.

**Traceability:** CV-MATH-001 §6.2

---

### REQ-BUNDLE-002: Manifest Hash Verification

**SHALL** verify manifest hash is correctly included in attestation.

**Formula:**
```
H_M = SHA256("CV:MANIFEST:v1" || JCS(manifest))
```

Where JCS() is RFC 8785 JSON Canonicalization.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BUNDLE-002.1 | Manifest SHALL be JCS-canonicalized before hashing | Test |
| REQ-BUNDLE-002.2 | Domain tag "CV:MANIFEST:v1" SHALL prefix input | Test |
| REQ-BUNDLE-002.3 | Manifest hash SHALL be a leaf in attestation tree | Test |
| REQ-BUNDLE-002.4 | Manifest version SHALL be validated | Test |

**Rationale:** JCS ensures deterministic JSON serialization.

**Traceability:** CV-MATH-001 §6.3

---

### REQ-BUNDLE-003: Component Hash Verification

**SHALL** verify all component hashes in the attestation tree.

**Components:**
1. `H_M` — Manifest hash
2. `H_W` — Weights hash (Q16.16 model)
3. `H_C` — Certificate hash (quant certificate)
4. `H_I` — Inference config hash
5. `H_P` — Policy hash (COE policy, optional)

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BUNDLE-003.1 | Each component hash SHALL be verified | Test |
| REQ-BUNDLE-003.2 | Missing required components SHALL fail verification | Test |
| REQ-BUNDLE-003.3 | Component order SHALL match manifest declaration | Test |
| REQ-BUNDLE-003.4 | Extra undeclared components SHALL be detected | Test |

**Rationale:** All components must be bound to prevent substitution attacks.

**Traceability:** CV-MATH-001 §6.4

---

### REQ-BUNDLE-004: Attestation Tree Reconstruction

**SHALL** reconstruct attestation tree and verify root.

**Algorithm:**
```
VERIFY_ATTESTATION(bundle):
    /* Extract component hashes */
    H_M = hash_manifest(bundle.manifest)
    H_W = hash_file(bundle.weights)
    H_C = hash_file(bundle.certificate)
    H_I = hash_file(bundle.inference_config)
    
    /* Build Merkle tree */
    leaves = [H_M, H_W, H_C, H_I]
    IF bundle.policy EXISTS:
        leaves.append(hash_file(bundle.policy))
    
    R_computed = merkle_root(leaves)
    
    RETURN (R_computed == bundle.attestation_root)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BUNDLE-004.1 | Tree SHALL use same construction as certifiable-deploy | Test |
| REQ-BUNDLE-004.2 | Leaf order SHALL match manifest component order | Test |
| REQ-BUNDLE-004.3 | Domain tags SHALL match certifiable-deploy | Test |

**Rationale:** Reconstruction proves bundle wasn't tampered with.

**Traceability:** CV-MATH-001 §6.5

---

### REQ-BUNDLE-005: Target Tuple Verification

**SHALL** verify target tuple matches deployment environment.

**Target Tuple Format:** `arch-vendor-device-abi`

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BUNDLE-005.1 | Architecture SHALL match current platform | Test |
| REQ-BUNDLE-005.2 | Wildcard "*" SHALL match any value | Test |
| REQ-BUNDLE-005.3 | Mismatch SHALL be reported but not fatal | Test |

**Rationale:** Target verification prevents deployment to wrong platform.

**Traceability:** CV-MATH-001 §6.6

---

### REQ-BUNDLE-006: Deploy Replay Verification (Stub)

**SHALL** define interface for full deploy replay.

**Note:** Full implementation requires integration with certifiable-deploy library.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BUNDLE-006.1 | Interface SHALL accept deploy configuration | Analysis |
| REQ-BUNDLE-006.2 | Interface SHALL accept expected attestation root | Test |
| REQ-BUNDLE-006.3 | Stub SHALL return "not implemented" status | Test |
| REQ-BUNDLE-006.4 | Stub SHALL NOT crash or cause undefined behavior | Test |

**Rationale:** Interface stability enables future integration.

**Traceability:** CV-MATH-001 §11.6

---

### REQ-BUNDLE-007: Error Handling

**SHALL** handle error conditions gracefully.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-BUNDLE-007.1 | NULL expected root SHALL return CV_ERR_NULL | Test |
| REQ-BUNDLE-007.2 | NULL result pointer SHALL return CV_ERR_NULL | Test |
| REQ-BUNDLE-007.3 | NULL faults pointer SHALL return CV_ERR_NULL | Test |
| REQ-BUNDLE-007.4 | Invalid bundle format SHALL return CV_ERR_PARSE | Test |
| REQ-BUNDLE-007.5 | Missing component SHALL return CV_ERR_INVALID | Test |

**Rationale:** Defensive programming prevents undefined behavior.

**Traceability:** CV-MATH-001 §14

---

## 5. Interface Specification

### 5.1 Functions

```c
/**
 * @brief Verify bundle attestation root (hash-only mode)
 * @param expected_root Expected attestation root from artifacts
 * @param computed_root Attestation root from loaded bundle
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success (check evidence.match for result)
 * @traceability REQ-BUNDLE-001
 */
cv_result_t cv_verify_bundle(const uint8_t expected_root[32],
                              const uint8_t computed_root[32],
                              cv_hash_evidence_t *evidence,
                              cv_fault_flags_t *faults);

/**
 * @brief Verify manifest hash
 * @param manifest JCS-canonicalized manifest JSON
 * @param manifest_len Length of manifest
 * @param expected_hash Expected manifest hash
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-BUNDLE-002
 */
cv_result_t cv_verify_manifest_hash(const uint8_t *manifest,
                                     size_t manifest_len,
                                     const uint8_t expected_hash[32],
                                     cv_hash_evidence_t *evidence,
                                     cv_fault_flags_t *faults);

/**
 * @brief Full deploy replay verification (stub)
 * @param deploy_config Deploy configuration (opaque)
 * @param expected_attestation_root Expected attestation root
 * @param result Output replay result structure
 * @param faults Fault flag accumulator
 * @return CV_OK (stub returns not-implemented status)
 * @traceability REQ-BUNDLE-006
 */
cv_result_t cv_replay_deploy(const void *deploy_config,
                              const uint8_t expected_attestation_root[32],
                              cv_replay_stage_result_t *result,
                              cv_fault_flags_t *faults);
```

### 5.2 Data Types

```c
/* Bundle component enumeration */
typedef enum {
    CV_COMPONENT_MANIFEST = 0,
    CV_COMPONENT_WEIGHTS,
    CV_COMPONENT_CERTIFICATE,
    CV_COMPONENT_INFERENCE_CONFIG,
    CV_COMPONENT_POLICY
} cv_component_t;

#define CV_COMPONENT_COUNT 5

/* Bundle verification context */
typedef struct {
    uint8_t attestation_root[32];
    uint8_t manifest_hash[32];
    uint8_t component_hashes[CV_COMPONENT_COUNT][32];
    uint32_t component_count;
    char target_tuple[64];
} cv_bundle_info_t;
```

---

## 6. Test Vectors

### 6.1 Manifest Hash Test Vector

**Input:**
```json
{"model":"test","version":"1.0.0"}
```

**JCS Canonicalized:**
```
{"model":"test","version":"1.0.0"}
```
(Keys already in lexicographic order)

**Expected:**
```
H_M = SHA256("CV:MANIFEST:v1" || '{"model":"test","version":"1.0.0"}')
```

### 6.2 Attestation Tree Test Vector

**Components (4):**
```
H_M = [manifest hash]
H_W = [weights hash]
H_C = [certificate hash]
H_I = [inference config hash]
```

**Tree Construction:**
```
L0 = SHA256("CV:LEAF:v1" || H_M)
L1 = SHA256("CV:LEAF:v1" || H_W)
L2 = SHA256("CV:LEAF:v1" || H_C)
L3 = SHA256("CV:LEAF:v1" || H_I)

N0 = SHA256("CV:MERKLE:v1" || L0 || L1)
N1 = SHA256("CV:MERKLE:v1" || L2 || L3)

R = SHA256("CV:MERKLE:v1" || N0 || N1)
```

---

## 7. Implementation Mapping

| Requirement | Source File | Function |
|-------------|-------------|----------|
| REQ-BUNDLE-001 | `src/verify/bundle.c` | `cv_verify_bundle()` |
| REQ-BUNDLE-002 | `src/verify/bundle.c` | `cv_verify_manifest_hash()` |
| REQ-BUNDLE-003 | `src/verify/bundle.c` | `cv_verify_component_hashes()` |
| REQ-BUNDLE-004 | `src/verify/bundle.c` | `cv_reconstruct_attestation()` |
| REQ-BUNDLE-005 | `src/verify/bundle.c` | `cv_verify_target_tuple()` |
| REQ-BUNDLE-006 | `src/verify/replay.c` | `cv_replay_deploy()` |
| REQ-BUNDLE-007 | All functions | Error checks |

---

## 8. Traceability Matrix

| Requirement | CV-MATH-001 | CV-STRUCT-001 | Test Case |
|-------------|-------------|---------------|-----------|
| REQ-BUNDLE-001 | §6.2 | §5.2 | test_bundle_root_* |
| REQ-BUNDLE-002 | §6.3 | §11.1 | test_manifest_hash_* |
| REQ-BUNDLE-003 | §6.4 | — | test_component_* |
| REQ-BUNDLE-004 | §6.5 | — | test_attestation_tree_* |
| REQ-BUNDLE-005 | §6.6 | — | test_target_tuple_* |
| REQ-BUNDLE-006 | §11.6 | §8.3 | test_deploy_replay_* |
| REQ-BUNDLE-007 | §14 | §2 | test_*_null, test_*_error |

---

## 9. Dependencies

| Dependency | Purpose | Status |
|------------|---------|--------|
| certifiable-deploy | Full replay | External |
| cv_hash.c | SHA-256 and Merkle | Internal |

---

## 10. Compliance

| Standard | Requirement | How Addressed |
|----------|-------------|---------------|
| DO-178C | Traceability | All requirements traced to math spec |
| DO-178C | Test coverage | Each requirement has test cases |
| IEC 62304 | Risk control | Component verification prevents tampering |
| ISO 26262 | Determinism | JCS ensures reproducible manifest hashing |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
