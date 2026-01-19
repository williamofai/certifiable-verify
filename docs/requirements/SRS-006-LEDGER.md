# SRS-006-LEDGER: Ledger Chain Verification

**Document ID:** SRS-006-LEDGER  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:**
- **Upstream:** CV-MATH-001 §8 (Ledger Chain Verification)
- **Structures:** CV-STRUCT-001 §5.4

---

## 1. Purpose

This document specifies the software requirements for verifying monitor ledger chains in the certifiable-verify pipeline. Ledger chain verification ensures that the runtime monitoring audit trail is intact and has not been tampered with.

---

## 2. Scope

This specification covers:
- Ledger genesis verification
- Hash chain verification
- Entry integrity verification
- Tamper detection
- Full monitor replay verification (stub)

---

## 3. Definitions

| Term | Definition |
|------|------------|
| **Ledger** | Append-only audit log of monitoring events |
| **Genesis** | First ledger entry, binding bundle and policy |
| **Entry** | Single monitoring event with hash chain link |
| **Digest** | Final hash of the ledger chain |
| **Tamper** | Unauthorized modification of ledger contents |

---

## 4. Requirements

### REQ-LEDGER-001: Genesis Verification

**SHALL** verify ledger genesis is correctly constructed.

**Formula:**
```
L_0 = SHA256("CV:LEDGER:GENESIS:v1" || R || H_P)
```

Where:
- `R` = Bundle attestation root (32 bytes)
- `H_P` = Policy hash (32 bytes)

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-LEDGER-001.1 | Genesis SHALL include bundle attestation root | Test |
| REQ-LEDGER-001.2 | Genesis SHALL include policy hash | Test |
| REQ-LEDGER-001.3 | Domain tag "CV:LEDGER:GENESIS:v1" SHALL prefix input | Test |
| REQ-LEDGER-001.4 | Genesis hash SHALL match recorded L_0 | Test |

**Rationale:** Genesis binds the ledger to specific bundle and policy.

**Traceability:** CV-MATH-001 §8.2

---

### REQ-LEDGER-002: Chain Verification

**SHALL** verify hash chain integrity for all entries.

**Formula:**
```
L_t = SHA256("CV:LEDGER:v1" || L_{t-1} || e_t)
```

Where:
- `L_{t-1}` = Previous entry digest (32 bytes)
- `e_t` = Serialized entry data

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-LEDGER-002.1 | Each entry SHALL link to previous digest | Test |
| REQ-LEDGER-002.2 | Domain tag "CV:LEDGER:v1" SHALL prefix input | Test |
| REQ-LEDGER-002.3 | Entry serialization SHALL be deterministic | Test |
| REQ-LEDGER-002.4 | Chain break SHALL be detected | Test |
| REQ-LEDGER-002.5 | First failure index SHALL be recorded | Test |

**Rationale:** Chain verification detects any modification or truncation.

**Traceability:** CV-MATH-001 §8.3

---

### REQ-LEDGER-003: Final Digest Verification

**SHALL** verify final ledger digest matches expected value.

**Predicate:**
```
VALID_LEDGER(L_n_expected) ≡ (L_n_computed == L_n_expected)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-LEDGER-003.1 | Digest comparison SHALL be constant-time | Test |
| REQ-LEDGER-003.2 | Result SHALL be recorded in cv_chain_evidence_t | Test |
| REQ-LEDGER-003.3 | Entry count SHALL be recorded | Test |

**Rationale:** Final digest proves complete chain integrity.

**Traceability:** CV-MATH-001 §8.4

---

### REQ-LEDGER-004: Entry Structure Verification

**SHALL** verify each entry contains required fields.

**Required Fields:**
- `sequence`: Monotonic sequence number (uint64_t)
- `timestamp`: Unix timestamp (uint64_t)
- `event_type`: Event type identifier (uint32_t)
- `payload`: Event-specific data (variable)
- `prev_digest`: Link to previous entry (32 bytes)

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-LEDGER-004.1 | Sequence SHALL be monotonically increasing | Test |
| REQ-LEDGER-004.2 | Timestamp SHALL be non-decreasing | Test |
| REQ-LEDGER-004.3 | Event type SHALL be valid | Test |
| REQ-LEDGER-004.4 | Prev digest SHALL match computed chain | Test |

**Rationale:** Structure validation ensures entry completeness.

**Traceability:** CV-MATH-001 §8.5

---

### REQ-LEDGER-005: Tamper Detection

**SHALL** detect tampering, truncation, or reordering.

**Tamper Types:**
1. **Modification** — Entry content changed
2. **Truncation** — Entries removed from end
3. **Insertion** — Entries added in middle
4. **Reordering** — Entry order changed
5. **Deletion** — Entries removed from middle

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-LEDGER-005.1 | Modified entry SHALL break chain | Test |
| REQ-LEDGER-005.2 | Truncation SHALL cause digest mismatch | Test |
| REQ-LEDGER-005.3 | Insertion SHALL break chain | Test |
| REQ-LEDGER-005.4 | Reordering SHALL break chain | Test |
| REQ-LEDGER-005.5 | Deletion SHALL break chain | Test |

**Rationale:** Tamper detection is essential for audit integrity.

**Traceability:** CV-MATH-001 §8.6

---

### REQ-LEDGER-006: Monitor Replay Verification (Stub)

**SHALL** define interface for full monitor replay.

**Note:** Full implementation requires integration with certifiable-monitor library.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-LEDGER-006.1 | Interface SHALL accept monitor configuration | Analysis |
| REQ-LEDGER-006.2 | Interface SHALL accept expected ledger digest | Test |
| REQ-LEDGER-006.3 | Stub SHALL return "not implemented" status | Test |
| REQ-LEDGER-006.4 | Stub SHALL NOT crash or cause undefined behavior | Test |

**Rationale:** Interface stability enables future integration.

**Traceability:** CV-MATH-001 §11.8

---

### REQ-LEDGER-007: Error Handling

**SHALL** handle error conditions gracefully.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-LEDGER-007.1 | NULL expected digest SHALL return CV_ERR_NULL | Test |
| REQ-LEDGER-007.2 | NULL result pointer SHALL return CV_ERR_NULL | Test |
| REQ-LEDGER-007.3 | NULL faults pointer SHALL return CV_ERR_NULL | Test |
| REQ-LEDGER-007.4 | Empty ledger SHALL be handled gracefully | Test |
| REQ-LEDGER-007.5 | Invalid entry SHALL return CV_ERR_INVALID | Test |

**Rationale:** Defensive programming prevents undefined behavior.

**Traceability:** CV-MATH-001 §14

---

## 5. Interface Specification

### 5.1 Functions

```c
/**
 * @brief Verify ledger genesis
 * @param bundle_root Bundle attestation root (R)
 * @param policy_hash Policy hash (H_P)
 * @param expected_genesis Expected genesis hash (L_0)
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-LEDGER-001
 */
cv_result_t cv_verify_ledger_genesis(const uint8_t bundle_root[32],
                                      const uint8_t policy_hash[32],
                                      const uint8_t expected_genesis[32],
                                      cv_hash_evidence_t *evidence,
                                      cv_fault_flags_t *faults);

/**
 * @brief Verify ledger chain integrity
 * @param entries Array of ledger entries
 * @param entry_count Number of entries
 * @param expected_digest Expected final digest (L_n)
 * @param evidence Output evidence structure
 * @param faults Fault flag accumulator
 * @return CV_OK on success (check evidence.all_valid for result)
 * @traceability REQ-LEDGER-002, REQ-LEDGER-003
 */
cv_result_t cv_verify_ledger(const cv_ledger_entry_t *entries,
                              uint64_t entry_count,
                              const uint8_t expected_digest[32],
                              cv_chain_evidence_t *evidence,
                              cv_fault_flags_t *faults);

/**
 * @brief Full monitor replay verification (stub)
 * @param monitor_config Monitor configuration (opaque)
 * @param expected_ledger_digest Expected final ledger digest
 * @param result Output replay result structure
 * @param faults Fault flag accumulator
 * @return CV_OK (stub returns not-implemented status)
 * @traceability REQ-LEDGER-006
 */
cv_result_t cv_replay_monitor(const void *monitor_config,
                               const uint8_t expected_ledger_digest[32],
                               cv_replay_stage_result_t *result,
                               cv_fault_flags_t *faults);
```

### 5.2 Data Types

```c
/* Ledger entry for verification */
typedef struct {
    uint64_t sequence;           /* Monotonic sequence number */
    uint64_t timestamp;          /* Unix timestamp */
    uint32_t event_type;         /* Event type identifier */
    const uint8_t *payload;      /* Event payload (caller-owned) */
    size_t payload_len;          /* Payload length */
    uint8_t prev_digest[32];     /* Link to previous entry */
    uint8_t entry_digest[32];    /* This entry's digest */
} cv_ledger_entry_t;

/* Ledger verification summary */
typedef struct {
    uint8_t genesis[32];         /* L_0 */
    uint8_t final_digest[32];    /* L_n */
    uint64_t entry_count;        /* n */
    uint8_t bundle_root[32];     /* R from genesis */
    uint8_t policy_hash[32];     /* H_P from genesis */
} cv_ledger_info_t;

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

### 6.1 Genesis Test Vector

**Input:**
```
R = [0x01] * 32 (bundle root)
H_P = [0x02] * 32 (policy hash)
```

**Expected:**
```
L_0 = SHA256("CV:LEDGER:GENESIS:v1" || R || H_P)
```

### 6.2 Chain Test Vector (3 entries)

**Genesis:**
```
L_0 = SHA256("CV:LEDGER:GENESIS:v1" || R || H_P)
```

**Entry 1:**
```
e_1 = serialize(sequence=1, timestamp=1000, event_type=1, payload="test1")
L_1 = SHA256("CV:LEDGER:v1" || L_0 || e_1)
```

**Entry 2:**
```
e_2 = serialize(sequence=2, timestamp=1001, event_type=2, payload="test2")
L_2 = SHA256("CV:LEDGER:v1" || L_1 || e_2)
```

**Expected final digest:** `L_2`

### 6.3 Tamper Detection Test Vectors

**Modified entry:**
```
Original: L_1 = SHA256("CV:LEDGER:v1" || L_0 || e_1)
Modified: e_1' ≠ e_1
Computed: L_1' = SHA256("CV:LEDGER:v1" || L_0 || e_1') ≠ L_1
Result: Chain broken at index 1
```

---

## 7. Implementation Mapping

| Requirement | Source File | Function |
|-------------|-------------|----------|
| REQ-LEDGER-001 | `src/verify/ledger.c` | `cv_verify_ledger_genesis()` |
| REQ-LEDGER-002 | `src/verify/ledger.c` | `cv_verify_ledger()` |
| REQ-LEDGER-003 | `src/verify/ledger.c` | `cv_verify_ledger()` |
| REQ-LEDGER-004 | `src/verify/ledger.c` | `cv_verify_entry_structure()` |
| REQ-LEDGER-005 | `src/verify/ledger.c` | (detected by chain verification) |
| REQ-LEDGER-006 | `src/verify/replay.c` | `cv_replay_monitor()` |
| REQ-LEDGER-007 | All functions | Error checks |

---

## 8. Traceability Matrix

| Requirement | CV-MATH-001 | CV-STRUCT-001 | Test Case |
|-------------|-------------|---------------|-----------|
| REQ-LEDGER-001 | §8.2 | §11.1 | test_genesis_* |
| REQ-LEDGER-002 | §8.3 | §5.4 | test_chain_* |
| REQ-LEDGER-003 | §8.4 | §5.4 | test_digest_* |
| REQ-LEDGER-004 | §8.5 | — | test_entry_structure_* |
| REQ-LEDGER-005 | §8.6 | — | test_tamper_* |
| REQ-LEDGER-006 | §11.8 | §8.3 | test_monitor_replay_* |
| REQ-LEDGER-007 | §14 | §2 | test_*_null, test_*_error |

---

## 9. Dependencies

| Dependency | Purpose | Status |
|------------|---------|--------|
| certifiable-monitor | Full replay | External |
| cv_hash.c | SHA-256 computation | Internal |
| cv_serialize.c | Entry serialization | Internal |

---

## 10. Compliance

| Standard | Requirement | How Addressed |
|----------|-------------|---------------|
| DO-178C | Traceability | All requirements traced to math spec |
| DO-178C | Test coverage | Each requirement has test cases |
| IEC 62304 | Risk control | Tamper detection ensures audit integrity |
| ISO 26262 | Determinism | Hash chain ensures reproducibility |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
