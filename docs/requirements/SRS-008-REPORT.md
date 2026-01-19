# SRS-008-REPORT: Verification Report Generation

**Document ID:** SRS-008-REPORT  
**Version:** 1.0.0  
**Status:** Final  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:**
- **Upstream:** CV-MATH-001 §10 (Report Structure)
- **Structures:** CV-STRUCT-001 §7

---

## 1. Purpose

This document specifies the software requirements for generating verification reports in the certifiable-verify pipeline. Reports provide a complete, self-authenticating record of verification results suitable for regulatory submission.

---

## 2. Scope

This specification covers:
- Report structure and content
- JSON serialization
- Report hash computation (self-authentication)
- Golden reference comparison
- Human-readable output

---

## 3. Definitions

| Term | Definition |
|------|------------|
| **Report** | Complete verification result document |
| **Self-hash** | Hash of report excluding the hash field itself |
| **Golden Reference** | Known-good verification result for comparison |
| **Platform** | Target architecture identifier (e.g., "x86_64") |

---

## 4. Requirements

### REQ-RPT-001: Report Structure

**SHALL** generate reports with all required fields.

**Required Fields:**
- `version`: Report format version (e.g., "1.0.0")
- `mode`: Verification mode (hash_only or full_replay)
- `platform`: Platform identifier
- `timestamp`: Unix timestamp
- `verifier_hash`: Hash of verifier binary (H_V)
- `stages`: Array of stage results
- `bindings`: Array of binding results
- `stages_passed`: Count of valid stages
- `bindings_passed`: Count of valid bindings
- `pipeline_valid`: Overall validity
- `report_hash`: Self-authenticating hash

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-001.1 | All required fields SHALL be present | Test |
| REQ-RPT-001.2 | Version SHALL follow semver format | Test |
| REQ-RPT-001.3 | Timestamp SHALL be valid Unix time | Test |
| REQ-RPT-001.4 | Platform SHALL be detected automatically | Test |

**Rationale:** Complete reports enable regulatory submission.

**Traceability:** CV-MATH-001 §10.1

---

### REQ-RPT-002: Stage Results

**SHALL** include results for all verification stages.

**Per-stage fields:**
- `stage`: Stage identifier (0-6)
- `name`: Stage name (human-readable)
- `valid`: Stage verification passed
- `evidence`: Detailed evidence structure
- `duration_us`: Verification time in microseconds

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-002.1 | All CV_STAGE_COUNT stages SHALL be included | Test |
| REQ-RPT-002.2 | Stage names SHALL match cv_stage_name() | Test |
| REQ-RPT-002.3 | Evidence SHALL be serialized completely | Test |
| REQ-RPT-002.4 | Duration SHALL be measured accurately | Test |

**Rationale:** Per-stage results enable debugging of failures.

**Traceability:** CV-MATH-001 §10.2

---

### REQ-RPT-003: Binding Results

**SHALL** include results for all binding verifications.

**Per-binding fields:**
- `from`: Source stage name
- `to`: Target stage name
- `field`: Field name verified
- `expected`: Expected hash (hex)
- `actual`: Actual hash (hex)
- `valid`: Binding verified

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-003.1 | All CV_BINDING_COUNT bindings SHALL be included | Test |
| REQ-RPT-003.2 | Hashes SHALL be hex-encoded (lowercase) | Test |
| REQ-RPT-003.3 | Stage names SHALL be human-readable | Test |

**Rationale:** Binding results show provenance chain integrity.

**Traceability:** CV-MATH-001 §10.3

---

### REQ-RPT-004: Report Self-Hash

**SHALL** compute self-authenticating hash over report contents.

**Formula:**
```
H_R = SHA256("CV:REPORT:v1" || version || mode || platform || 
             timestamp || H_V || stages[0..6] || bindings[0..5] ||
             stages_passed || bindings_passed || pipeline_valid)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-004.1 | Hash SHALL exclude report_hash field | Test |
| REQ-RPT-004.2 | Hash SHALL use domain tag "CV:REPORT:v1" | Test |
| REQ-RPT-004.3 | Hash SHALL be deterministic | Test |
| REQ-RPT-004.4 | Modified report SHALL produce different hash | Test |

**Rationale:** Self-hash prevents report tampering.

**Traceability:** CV-MATH-001 §10.4

---

### REQ-RPT-005: JSON Serialization

**SHALL** serialize reports as valid JSON.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-005.1 | Output SHALL be valid JSON | Test |
| REQ-RPT-005.2 | Hashes SHALL be hex-encoded strings | Test |
| REQ-RPT-005.3 | Booleans SHALL be JSON true/false | Test |
| REQ-RPT-005.4 | Integers SHALL be JSON numbers | Test |
| REQ-RPT-005.5 | Output SHALL be deterministic (same input → same JSON) | Test |

**Rationale:** JSON enables interoperability with other tools.

**Traceability:** CV-MATH-001 §10.5

---

### REQ-RPT-006: Golden Reference Comparison

**SHALL** support comparison against golden reference reports.

**Predicate:**
```
MATCHES_GOLDEN(report, golden) ≡ 
    (report.stages[*].valid == golden.stages[*].valid) ∧
    (report.bindings[*].valid == golden.bindings[*].valid) ∧
    (report.pipeline_valid == golden.pipeline_valid)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-006.1 | Golden path MAY be NULL (skip comparison) | Test |
| REQ-RPT-006.2 | Stage validity SHALL be compared | Test |
| REQ-RPT-006.3 | Binding validity SHALL be compared | Test |
| REQ-RPT-006.4 | Pipeline validity SHALL be compared | Test |
| REQ-RPT-006.5 | Mismatch details SHALL be recorded | Test |

**Rationale:** Golden comparison enables regression testing.

**Traceability:** CV-MATH-001 §10.6

---

### REQ-RPT-007: Platform Detection

**SHALL** automatically detect platform identifier.

**Platform Strings:**
- `"x86_64"` — 64-bit x86
- `"aarch64"` — 64-bit ARM
- `"riscv64"` — 64-bit RISC-V
- `"unknown"` — Unrecognized platform

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-007.1 | Platform SHALL be detected at runtime | Test |
| REQ-RPT-007.2 | Unknown platforms SHALL return "unknown" | Test |
| REQ-RPT-007.3 | Platform string SHALL fit in 32 bytes | Test |

**Rationale:** Platform detection enables cross-platform verification.

**Traceability:** CV-MATH-001 §10.7

---

### REQ-RPT-008: Verifier Hash

**SHALL** compute hash of verifier binary for reproducibility.

**Formula:**
```
H_V = SHA256(verifier_binary)
```

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-008.1 | Verifier binary path SHALL be detectable | Test |
| REQ-RPT-008.2 | Binary SHALL be hashed completely | Test |
| REQ-RPT-008.3 | Hash failure SHALL use zeros | Test |

**Rationale:** Verifier hash ensures same tool was used.

**Traceability:** CV-MATH-001 §10.8

---

### REQ-RPT-009: Error Handling

**SHALL** handle error conditions gracefully.

**Sub-requirements:**

| ID | Requirement | Verification |
|----|-------------|--------------|
| REQ-RPT-009.1 | NULL report pointer SHALL return CV_ERR_NULL | Test |
| REQ-RPT-009.2 | NULL output path SHALL skip file write | Test |
| REQ-RPT-009.3 | Write failure SHALL return CV_ERR_IO | Test |
| REQ-RPT-009.4 | NULL faults pointer SHALL return CV_ERR_NULL | Test |

**Rationale:** Defensive programming prevents undefined behavior.

**Traceability:** CV-MATH-001 §14

---

## 5. Interface Specification

### 5.1 Functions

```c
/**
 * @brief Initialize report structure
 * @param report Report to initialize
 * @param mode Verification mode
 * @traceability REQ-RPT-001
 */
void cv_report_init(cv_report_t *report, cv_mode_t mode);

/**
 * @brief Finalize report (compute self-hash)
 * @param report Report to finalize
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-RPT-004
 */
cv_result_t cv_report_finalize(cv_report_t *report,
                                cv_fault_flags_t *faults);

/**
 * @brief Write report to JSON file
 * @param report Report to write
 * @param path Output file path
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-RPT-005
 */
cv_result_t cv_report_write_json(const cv_report_t *report,
                                  const char *path,
                                  cv_fault_flags_t *faults);

/**
 * @brief Compare report against golden reference
 * @param report Report to compare
 * @param golden_path Path to golden reference JSON
 * @param matches Output: true if reports match
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-RPT-006
 */
cv_result_t cv_report_compare_golden(const cv_report_t *report,
                                      const char *golden_path,
                                      bool *matches,
                                      cv_fault_flags_t *faults);

/**
 * @brief Get platform identifier string
 * @return Platform string (static, do not free)
 * @traceability REQ-RPT-007
 */
const char *cv_get_platform(void);

/**
 * @brief Compute verifier binary hash
 * @param hash_out Output buffer for 32-byte hash
 * @param faults Fault flag accumulator
 * @return CV_OK on success
 * @traceability REQ-RPT-008
 */
cv_result_t cv_get_verifier_hash(uint8_t hash_out[32],
                                  cv_fault_flags_t *faults);
```

### 5.2 Data Types

```c
/* From CV-STRUCT-001 §7.3 */
typedef struct {
    /* Header */
    char version[16];
    cv_mode_t mode;
    char platform[32];
    uint64_t timestamp;
    uint8_t verifier_hash[32];
    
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
```

---

## 6. JSON Schema

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "Certifiable Verify Report",
  "type": "object",
  "required": ["version", "mode", "platform", "timestamp", "verifier_hash",
               "stages", "bindings", "stages_passed", "bindings_passed",
               "pipeline_valid", "report_hash"],
  "properties": {
    "version": { "type": "string", "pattern": "^\\d+\\.\\d+\\.\\d+$" },
    "mode": { "type": "string", "enum": ["hash_only", "full_replay"] },
    "platform": { "type": "string" },
    "timestamp": { "type": "integer", "minimum": 0 },
    "verifier_hash": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
    "stages": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["stage", "name", "valid", "duration_us"],
        "properties": {
          "stage": { "type": "integer", "minimum": 0, "maximum": 6 },
          "name": { "type": "string" },
          "valid": { "type": "boolean" },
          "duration_us": { "type": "integer", "minimum": 0 }
        }
      }
    },
    "bindings": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["from", "to", "field", "expected", "actual", "valid"],
        "properties": {
          "from": { "type": "string" },
          "to": { "type": "string" },
          "field": { "type": "string" },
          "expected": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
          "actual": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
          "valid": { "type": "boolean" }
        }
      }
    },
    "stages_passed": { "type": "integer", "minimum": 0 },
    "bindings_passed": { "type": "integer", "minimum": 0 },
    "pipeline_valid": { "type": "boolean" },
    "report_hash": { "type": "string", "pattern": "^[0-9a-f]{64}$" }
  }
}
```

---

## 7. Example Report

```json
{
  "version": "1.0.0",
  "mode": "hash_only",
  "platform": "x86_64",
  "timestamp": 1737302400,
  "verifier_hash": "a1b2c3d4e5f6...",
  "stages": [
    {
      "stage": 0,
      "name": "data",
      "valid": true,
      "duration_us": 1234
    },
    {
      "stage": 1,
      "name": "training",
      "valid": true,
      "duration_us": 567
    }
  ],
  "bindings": [
    {
      "from": "data",
      "to": "training",
      "field": "data_merkle_root",
      "expected": "abc123...",
      "actual": "abc123...",
      "valid": true
    }
  ],
  "stages_passed": 7,
  "bindings_passed": 6,
  "pipeline_valid": true,
  "report_hash": "def456..."
}
```

---

## 8. Implementation Mapping

| Requirement | Source File | Function |
|-------------|-------------|----------|
| REQ-RPT-001 | `src/report/report.c` | `cv_report_init()` |
| REQ-RPT-002 | `src/report/report.c` | `cv_report_add_stage()` |
| REQ-RPT-003 | `src/report/report.c` | `cv_report_add_binding()` |
| REQ-RPT-004 | `src/report/report.c` | `cv_report_finalize()` |
| REQ-RPT-005 | `src/report/report.c` | `cv_report_write_json()` |
| REQ-RPT-006 | `src/report/report.c` | `cv_report_compare_golden()` |
| REQ-RPT-007 | `src/cv_platform.c` | `cv_get_platform()` |
| REQ-RPT-008 | `src/cv_platform.c` | `cv_get_verifier_hash()` |
| REQ-RPT-009 | All functions | Error checks |

---

## 9. Traceability Matrix

| Requirement | CV-MATH-001 | CV-STRUCT-001 | Test Case |
|-------------|-------------|---------------|-----------|
| REQ-RPT-001 | §10.1 | §7.3 | test_report_structure_* |
| REQ-RPT-002 | §10.2 | §7.1 | test_stage_results_* |
| REQ-RPT-003 | §10.3 | §6.1 | test_binding_results_* |
| REQ-RPT-004 | §10.4 | §11.1 | test_report_hash_* |
| REQ-RPT-005 | §10.5 | — | test_json_* |
| REQ-RPT-006 | §10.6 | — | test_golden_* |
| REQ-RPT-007 | §10.7 | — | test_platform_* |
| REQ-RPT-008 | §10.8 | — | test_verifier_hash_* |
| REQ-RPT-009 | §14 | §2 | test_*_null, test_*_error |

---

## 10. Compliance

| Standard | Requirement | How Addressed |
|----------|-------------|---------------|
| DO-178C | Traceability | All requirements traced to math spec |
| DO-178C | Test coverage | Each requirement has test cases |
| IEC 62304 | Documentation | JSON schema provides formal specification |
| ISO 26262 | Determinism | Self-hash ensures report integrity |

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial release |

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
