# CV-MATH-001: Certifiable Verify Mathematical Specification

**Document ID:** CV-MATH-001  
**Version:** 1.0.0  
**Status:** Draft  
**Author:** William Murray  
**Date:** January 19, 2026  

**Traceability:** This document provides the mathematical foundation for certifiable-verify. All code in `src/verify/` SHALL be a literal transcription of the mathematics herein.

---

## §1 Introduction

### §1.1 Purpose

This document specifies the mathematical foundations for verifying the complete certifiable-* ML pipeline. Verification proves that:

1. All artifacts are internally consistent
2. All artifacts are correctly bound to each other
3. The pipeline can be deterministically replayed to produce bit-identical results

### §1.2 Scope

Certifiable-verify validates artifacts from:
- certifiable-data (data provenance)
- certifiable-training (training proofs)
- certifiable-quant (quantization certificates)
- certifiable-deploy (bundle attestation)
- certifiable-inference (inference results)
- certifiable-monitor (audit ledger)

### §1.3 Verification Modes

| Mode | Description | Time Complexity | Use Case |
|------|-------------|-----------------|----------|
| `CV_MODE_HASH_ONLY` | Chain verification only | O(n) hash comparisons | Production audits, CI/CD |
| `CV_MODE_FULL_REPLAY` | Complete deterministic replay | O(full pipeline) | Certification, demos |

### §1.4 Notation

| Symbol | Meaning |
|--------|---------|
| H(x) | SHA-256 hash of x |
| ∥ | Concatenation |
| ≡ | Definition / equivalence |
| ∧ | Logical AND |
| ∀ | For all |
| ∈ | Element of |
| [a, b) | Half-open interval |
| ⊥ | Invalid / bottom |

### §1.5 Hash Function

All hashing uses SHA-256 as defined in FIPS 180-4:

```
H: {0,1}* → {0,1}^256
```

Implementation SHALL use the deterministic SHA-256 from certifiable-monitor (`cm_sha256`).

### §1.6 Verifier Integrity

The certifiable-verify binary itself is part of the trusted computing base. Its SHA-256 hash (H_V) SHALL be recorded and compared against an approved verifier allowlist during certification audits.

```
H_V = H(certifiable-verify binary)

Verification results are valid iff:
    H_V ∈ Approved_Verifier_Set
```

The verification report (§10) SHALL include `verifier_hash` to enable meta-verification. This completes the trust chain: the verifier that verifies the pipeline is itself verifiable.

```c
typedef struct {
    /* ... existing fields ... */
    uint8_t verifier_hash[32];          /* H_V — hash of this binary */
} cv_report_t;
```

---

## §2 Verification Predicates

### §2.1 Master Predicate

The complete pipeline is valid if and only if all stages are valid and all bindings are correct:

```
VALID(pipeline) ≡ 
    VALID_DATA(artifacts.data) ∧
    VALID_TRAINING(artifacts.training) ∧
    VALID_QUANT(artifacts.quant) ∧
    VALID_BUNDLE(artifacts.bundle) ∧
    VALID_INFERENCE(artifacts.inference) ∧
    VALID_LEDGER(artifacts.ledger) ∧
    VALID_BINDING(artifacts)
```

### §2.2 Predicate Return Type

Each verification predicate returns:

```c
typedef struct {
    bool valid;                     /* Verification passed */
    cv_evidence_t evidence;         /* Cryptographic evidence */
    cv_failure_t failure;           /* Failure details if !valid */
} cv_predicate_result_t;
```

### §2.3 Evidence Types

```c
typedef enum {
    CV_EVIDENCE_HASH,               /* Hash comparison */
    CV_EVIDENCE_BOUND,              /* Value within bounds */
    CV_EVIDENCE_CHAIN,              /* Hash chain verification */
    CV_EVIDENCE_REPLAY              /* Replay verification */
} cv_evidence_type_t;

typedef struct {
    cv_evidence_type_t type;
    uint8_t expected[32];           /* Expected hash */
    uint8_t computed[32];           /* Computed hash */
    bool match;                     /* expected == computed */
} cv_hash_evidence_t;

typedef struct {
    cv_evidence_type_t type;
    int32_t value;                  /* Observed value */
    int32_t min;                    /* Lower bound */
    int32_t max;                    /* Upper bound */
    bool within;                    /* min ≤ value ≤ max */
} cv_bound_evidence_t;

typedef struct {
    cv_evidence_type_t type;
    uint64_t length;                /* Chain length */
    uint64_t verified;              /* Entries verified */
    uint64_t first_failure;         /* Index of first failure (if any) */
    bool all_valid;                 /* All entries valid */
} cv_chain_evidence_t;
```

---

## §3 Data Provenance Verification

### §3.1 Overview

Data provenance verification confirms that the Merkle root `M_data` correctly commits to all training batches.

### §3.2 Batch Hash Function

Each batch is hashed with domain separation:

```
H_batch(B) = H("CT:BATCH:v1" ∥ epoch ∥ batch_idx ∥ sample_count ∥ samples)
```

Where:
- `epoch`: uint32_t, little-endian
- `batch_idx`: uint32_t, little-endian
- `sample_count`: uint32_t, little-endian
- `samples`: concatenated sample bytes

### §3.3 Merkle Tree Construction

Given n batch hashes h₀, h₁, ..., h_{n-1}:

**Leaf level:**
```
L₀[i] = h_i for i ∈ [0, n)
```

**Internal levels (bottom-up):**
```
L_{k+1}[i] = H("CT:MERKLE:v1" ∥ L_k[2i] ∥ L_k[2i+1])
```

**Odd node handling:**
If level k has odd count, promote last node:
```
L_{k+1}[⌊count/2⌋] = L_k[count-1]  (if count is odd)
```

**Root:**
```
M_data = L_d[0]  where d = ⌈log₂(n)⌉
```

### §3.4 Verification Predicate

```
VALID_DATA(data_artifacts) ≡
    let batches = data_artifacts.batches
    let n = |batches|
    let h[i] = H_batch(batches[i]) for i ∈ [0, n)
    let M_computed = MerkleRoot(h[0], ..., h[n-1])
    return (M_computed == data_artifacts.M_data)
```

### §3.5 Verification Algorithm

```
cv_verify_data(artifacts, evidence, faults):
    INPUT: artifacts.data containing batches[] and M_data
    OUTPUT: (valid, evidence)
    
    n ← |artifacts.data.batches|
    ALLOCATE leaf_hashes[n]
    
    FOR i ← 0 TO n-1:
        leaf_hashes[i] ← cv_hash_batch(artifacts.data.batches[i], faults)
    
    M_computed ← cv_merkle_root(leaf_hashes, n, faults)
    
    evidence.type ← CV_EVIDENCE_HASH
    evidence.expected ← artifacts.data.M_data
    evidence.computed ← M_computed
    evidence.match ← (M_computed == artifacts.data.M_data)
    
    RETURN evidence.match
```

---

## §4 Training Proof Verification

### §4.1 Overview

Training proof verification confirms that the sequence of weight updates is internally consistent.

### §4.2 Training Proof Structure

```c
typedef struct {
    uint8_t initial_weights_hash[32];   /* H(W₀) */
    uint8_t data_root[32];              /* M_data binding */
    uint32_t epochs;
    uint32_t batches_per_epoch;
    cv_training_step_t steps[];         /* One per (epoch, batch) */
    uint8_t final_weights_hash[32];     /* H(W_final) */
} cv_training_proof_t;

typedef struct {
    uint32_t epoch;
    uint32_t batch_idx;
    int32_t loss_q16;                   /* Loss in Q16.16 */
    uint8_t weights_hash[32];           /* H(W) after this step */
} cv_training_step_t;
```

### §4.3 Step Hash Function

Each training step is committed as:

```
H_step(step) = H("CT:TRAINING:STEP:v1" ∥ epoch ∥ batch_idx ∥ loss ∥ weights_hash)
```

### §4.4 Training Chain Construction

The training proof forms a hash chain:

```
C₀ = H("CT:TRAINING:GENESIS:v1" ∥ initial_weights_hash ∥ data_root ∥ hyperparams_hash)
C_t = H("CT:TRAINING:v1" ∥ C_{t-1} ∥ H_step(step_t))
```

Final proof hash:
```
H_train = C_T where T = epochs × batches_per_epoch
```

### §4.5 Verification Predicate (Hash-Only Mode)

```
VALID_TRAINING_HASH(training_artifacts) ≡
    let proof = training_artifacts.proof
    let C₀ = H("CT:TRAINING:GENESIS:v1" ∥ proof.initial_weights_hash ∥ 
               proof.data_root ∥ proof.hyperparams_hash)
    let C ← C₀
    FOR t ← 0 TO |proof.steps| - 1:
        C ← H("CT:TRAINING:v1" ∥ C ∥ H_step(proof.steps[t]))
    return (C == training_artifacts.H_train) ∧
           (proof.steps[T-1].weights_hash == proof.final_weights_hash)
```

### §4.6 Verification Algorithm (Hash-Only)

```
cv_verify_training_hash(artifacts, evidence, faults):
    INPUT: artifacts.training containing proof and H_train
    OUTPUT: (valid, evidence)
    
    proof ← artifacts.training.proof
    T ← proof.epochs × proof.batches_per_epoch
    
    /* Compute genesis */
    genesis_preimage ← "CT:TRAINING:GENESIS:v1" ∥ 
                       proof.initial_weights_hash ∥
                       proof.data_root ∥
                       proof.hyperparams_hash
    C ← H(genesis_preimage)
    
    /* Verify chain */
    FOR t ← 0 TO T-1:
        step_hash ← cv_hash_training_step(proof.steps[t], faults)
        chain_preimage ← "CT:TRAINING:v1" ∥ C ∥ step_hash
        C ← H(chain_preimage)
    
    evidence.type ← CV_EVIDENCE_CHAIN
    evidence.length ← T
    evidence.verified ← T
    evidence.all_valid ← (C == artifacts.training.H_train)
    
    RETURN evidence.all_valid
```

---

## §5 Quantization Certificate Verification

### §5.1 Overview

Quantization certificate verification confirms that the FP32→Q16.16 conversion is within certified error bounds.

### §5.2 Certificate Structure

```c
typedef struct {
    uint8_t input_hash[32];             /* H(W_fp32) */
    uint8_t output_hash[32];            /* H(W_q16) */
    uint32_t layer_count;
    cq_layer_cert_t layers[];           /* Per-layer certificates */
    int32_t max_error_lsb;              /* Maximum error in LSBs */
    uint8_t certificate_hash[32];       /* H(this certificate) */
} cq_certificate_t;

typedef struct {
    uint32_t layer_idx;
    uint32_t weight_count;
    int32_t max_error_lsb;              /* Max |W_fp32 - W_q16| for this layer */
    int32_t mean_error_lsb;             /* Mean error */
    uint8_t layer_hash[32];             /* H(W_q16 for this layer) */
} cq_layer_cert_t;
```

### §5.3 Certificate Hash Function

```
H_cert = H("CQ:CERT:v1" ∥ input_hash ∥ output_hash ∥ layer_count ∥ 
           layers[0] ∥ ... ∥ layers[n-1] ∥ max_error_lsb)
```

### §5.4 Error Bound Verification

For certified error bound ε_max (in LSBs):

```
VALID_ERROR_BOUND(cert, ε_max) ≡
    cert.max_error_lsb ≤ ε_max ∧
    ∀l ∈ [0, cert.layer_count): cert.layers[l].max_error_lsb ≤ ε_max
```

### §5.5 Verification Predicate (Hash-Only Mode)

```
VALID_QUANT_HASH(quant_artifacts, ε_max) ≡
    let cert = quant_artifacts.certificate
    let H_computed = H("CQ:CERT:v1" ∥ ... )  /* As defined in §5.3 */
    return (H_computed == cert.certificate_hash) ∧
           VALID_ERROR_BOUND(cert, ε_max)
```

### §5.6 Verification Algorithm (Hash-Only)

```
cv_verify_quant_hash(artifacts, error_bound, evidence, faults):
    INPUT: artifacts.quant containing certificate, error_bound
    OUTPUT: (valid, evidence)
    
    cert ← artifacts.quant.certificate
    
    /* Recompute certificate hash */
    H_computed ← cv_hash_certificate(cert, faults)
    
    /* Check error bounds */
    bound_valid ← (cert.max_error_lsb ≤ error_bound)
    FOR l ← 0 TO cert.layer_count - 1:
        IF cert.layers[l].max_error_lsb > error_bound:
            bound_valid ← false
            BREAK
    
    evidence.type ← CV_EVIDENCE_HASH
    evidence.expected ← cert.certificate_hash
    evidence.computed ← H_computed
    evidence.match ← (H_computed == cert.certificate_hash) ∧ bound_valid
    
    RETURN evidence.match
```

---

## §6 Bundle Attestation Verification

### §6.1 Overview

Bundle attestation verification confirms that the deployment bundle is internally consistent and correctly attested.

### §6.2 Bundle Structure (from certifiable-deploy)

```c
typedef struct {
    cd_manifest_t manifest;
    uint8_t manifest_hash[32];          /* H(JCS(manifest)) */
    uint8_t attestation_root[32];       /* R */
    uint64_t timestamp;
    cd_signer_t signers[];              /* Optional certificate chain */
} cd_bundle_t;

typedef struct {
    char version[16];
    char model_name[64];
    uint32_t entry_count;
    cd_entry_t entries[];
    uint8_t quant_cert_hash[32];        /* Binding to quant certificate */
} cd_manifest_t;

typedef struct {
    char name[64];
    uint64_t offset;
    uint64_t size;
    uint8_t hash[32];
} cd_entry_t;
```

### §6.3 Manifest Hash (JCS Canonicalization)

The manifest is hashed using JSON Canonicalization Scheme (RFC 8785):

```
H_M = H(JCS_canonicalize(manifest))
```

### §6.4 Attestation Root

```
R = H("CD:ATTEST:v1" ∥ H_M ∥ timestamp ∥ signer_chain_hash)
```

Where `signer_chain_hash` is:
- `0x00...00` (32 zero bytes) if no signers
- `H(signer[0] ∥ signer[1] ∥ ...)` if signers present

### §6.5 Entry Verification

Each entry's hash must match its content:

```
VALID_ENTRY(entry, bundle_bytes) ≡
    let content = bundle_bytes[entry.offset : entry.offset + entry.size]
    let H_computed = H(content)
    return (H_computed == entry.hash)
```

### §6.6 Verification Predicate

```
VALID_BUNDLE(bundle_artifacts) ≡
    let bundle = bundle_artifacts.bundle
    let H_M_computed = H(JCS_canonicalize(bundle.manifest))
    let entries_valid = ∀e ∈ bundle.manifest.entries: VALID_ENTRY(e, bundle_bytes)
    let R_computed = H("CD:ATTEST:v1" ∥ H_M_computed ∥ bundle.timestamp ∥ signer_chain_hash)
    return (H_M_computed == bundle.manifest_hash) ∧
           entries_valid ∧
           (R_computed == bundle.attestation_root)
```

### §6.7 Verification Algorithm

```
cv_verify_bundle(artifacts, evidence, faults):
    INPUT: artifacts.bundle containing bundle and bundle_bytes
    OUTPUT: (valid, evidence)
    
    bundle ← artifacts.bundle.bundle
    
    /* Verify manifest hash */
    manifest_json ← cv_serialize_manifest(bundle.manifest)
    manifest_canonical ← cv_jcs_canonicalize(manifest_json, faults)
    H_M_computed ← H(manifest_canonical)
    
    IF H_M_computed ≠ bundle.manifest_hash:
        evidence.type ← CV_EVIDENCE_HASH
        evidence.expected ← bundle.manifest_hash
        evidence.computed ← H_M_computed
        evidence.match ← false
        RETURN false
    
    /* Verify each entry */
    FOR i ← 0 TO bundle.manifest.entry_count - 1:
        entry ← bundle.manifest.entries[i]
        content ← artifacts.bundle.bytes[entry.offset : entry.offset + entry.size]
        H_entry ← H(content)
        
        IF H_entry ≠ entry.hash:
            evidence.type ← CV_EVIDENCE_HASH
            evidence.expected ← entry.hash
            evidence.computed ← H_entry
            evidence.match ← false
            RETURN false
    
    /* Verify attestation root */
    signer_hash ← cv_compute_signer_hash(bundle.signers)
    R_preimage ← "CD:ATTEST:v1" ∥ H_M_computed ∥ bundle.timestamp ∥ signer_hash
    R_computed ← H(R_preimage)
    
    evidence.type ← CV_EVIDENCE_HASH
    evidence.expected ← bundle.attestation_root
    evidence.computed ← R_computed
    evidence.match ← (R_computed == bundle.attestation_root)
    
    RETURN evidence.match
```

---

## §7 Inference Result Verification

### §7.1 Overview

Inference verification confirms that the recorded predictions match the expected hash.

### §7.2 Prediction Hash Function

```
H_pred = H("CI:PREDICTIONS:v1" ∥ sample_count ∥ pred[0] ∥ pred[1] ∥ ... ∥ pred[n-1])
```

Where each `pred[i]` is serialized as:
- `sample_idx`: uint32_t, little-endian
- `output_count`: uint32_t, little-endian
- `outputs[]`: int32_t[], little-endian (Q16.16 values)

### §7.3 Activation Bounds

For each layer l with bounds [min_l, max_l]:

```
VALID_ACTIVATION(activations, layer_bounds) ≡
    ∀l ∈ layers:
        ∀a ∈ activations[l]:
            layer_bounds[l].min ≤ a ≤ layer_bounds[l].max
```

### §7.4 Verification Predicate (Hash-Only Mode)

```
VALID_INFERENCE_HASH(inference_artifacts) ≡
    let preds = inference_artifacts.predictions
    let H_computed = H("CI:PREDICTIONS:v1" ∥ |preds| ∥ serialize(preds))
    return (H_computed == inference_artifacts.H_pred)
```

### §7.5 Verification Algorithm (Hash-Only)

```
cv_verify_inference_hash(artifacts, evidence, faults):
    INPUT: artifacts.inference containing predictions and H_pred
    OUTPUT: (valid, evidence)
    
    preds ← artifacts.inference.predictions
    n ← |preds|
    
    /* Serialize predictions */
    buffer ← "CI:PREDICTIONS:v1" ∥ serialize_u32(n)
    FOR i ← 0 TO n-1:
        buffer ← buffer ∥ serialize_prediction(preds[i])
    
    H_computed ← H(buffer)
    
    evidence.type ← CV_EVIDENCE_HASH
    evidence.expected ← artifacts.inference.H_pred
    evidence.computed ← H_computed
    evidence.match ← (H_computed == artifacts.inference.H_pred)
    
    RETURN evidence.match
```

---

## §8 Ledger Chain Verification

### §8.1 Overview

Ledger verification confirms the integrity of the monitoring audit trail.

### §8.2 Ledger Structure (from certifiable-monitor)

```c
typedef struct {
    uint8_t L_prev[32];                 /* Previous chain digest */
    uint64_t seq_next;                  /* Next sequence number */
    uint8_t bundle_root[32];            /* R (cached) */
    uint8_t policy_hash[32];            /* H_P (cached) */
    bool initialized;
} cm_ledger_ctx_t;

typedef struct {
    cm_ledger_header_t hdr;
    const uint8_t *payload;
} cm_ledger_entry_t;

typedef struct {
    uint64_t seq;
    uint64_t window_id;
    uint32_t event_type;
    uint32_t payload_len;
    uint64_t time_tick;
    uint8_t bundle_root[32];
    uint8_t policy_hash[32];
} cm_ledger_header_t;
```

### §8.3 Genesis Hash

```
L₀ = H("CM:LEDGER:GENESIS:v1" ∥ R ∥ H_P)
```

Where:
- R = bundle attestation root (32 bytes)
- H_P = policy hash (32 bytes)

### §8.4 Entry Hash

```
e_t = H("CM:LEDGER:ENTRY:v1" ∥ serialize(E_t))
```

Where `serialize(E_t)` is the header followed by payload, little-endian.

### §8.5 Chain Extension

```
L_t = H("CM:LEDGER:v1" ∥ L_{t-1} ∥ e_t)
```

### §8.6 Verification Predicate

```
VALID_LEDGER(ledger_artifacts) ≡
    let entries = ledger_artifacts.entries
    let R = ledger_artifacts.bundle_root
    let H_P = ledger_artifacts.policy_hash
    let L_n_expected = ledger_artifacts.final_digest
    
    /* Verify genesis */
    let L₀ = H("CM:LEDGER:GENESIS:v1" ∥ R ∥ H_P)
    
    /* Verify chain */
    let L ← L₀
    FOR t ← 0 TO |entries| - 1:
        let e_t = H("CM:LEDGER:ENTRY:v1" ∥ serialize(entries[t]))
        L ← H("CM:LEDGER:v1" ∥ L ∥ e_t)
        
        /* Verify sequence monotonicity */
        IF t > 0 ∧ entries[t].hdr.seq ≤ entries[t-1].hdr.seq:
            return false  /* Reordering detected */
    
    return (L == L_n_expected)
```

### §8.7 Tamper Detection

| Condition | Detection |
|-----------|-----------|
| Truncation | `entry_count < expected` or final L_n mismatch |
| Tampering | Any L_t recomputation mismatch |
| Reordering | Sequence numbers non-monotonic |
| Insertion | Chain breaks at insertion point |

### §8.8 Verification Algorithm

```
cv_verify_ledger(artifacts, evidence, faults):
    INPUT: artifacts.ledger containing entries[], bundle_root, policy_hash, L_n_expected
    OUTPUT: (valid, evidence)
    
    entries ← artifacts.ledger.entries
    n ← |entries|
    
    /* Compute genesis */
    genesis_preimage ← "CM:LEDGER:GENESIS:v1" ∥ 
                       artifacts.ledger.bundle_root ∥
                       artifacts.ledger.policy_hash
    L ← H(genesis_preimage)
    
    /* Verify chain */
    prev_seq ← 0
    FOR t ← 0 TO n-1:
        /* Check sequence monotonicity */
        IF t > 0 ∧ entries[t].hdr.seq ≤ prev_seq:
            evidence.type ← CV_EVIDENCE_CHAIN
            evidence.length ← n
            evidence.verified ← t
            evidence.first_failure ← t
            evidence.all_valid ← false
            RETURN false
        prev_seq ← entries[t].hdr.seq
        
        /* Compute entry hash */
        entry_serialized ← cv_serialize_entry(entries[t])
        e_t ← H("CM:LEDGER:ENTRY:v1" ∥ entry_serialized)
        
        /* Extend chain */
        chain_preimage ← "CM:LEDGER:v1" ∥ L ∥ e_t
        L ← H(chain_preimage)
    
    evidence.type ← CV_EVIDENCE_CHAIN
    evidence.length ← n
    evidence.verified ← n
    evidence.all_valid ← (L == artifacts.ledger.L_n_expected)
    
    IF NOT evidence.all_valid:
        evidence.first_failure ← n  /* Final hash mismatch */
    
    RETURN evidence.all_valid
```

---

## §9 Cross-Artifact Binding Verification

### §9.1 Overview

Binding verification confirms that artifacts correctly reference each other, forming a coherent provenance chain.

### §9.2 Binding Graph

```
                    ┌─────────────┐
                    │    data     │
                    │   M_data    │
                    └──────┬──────┘
                           │ (1)
                           ▼
                    ┌─────────────┐
                    │  training   │
                    │  H_train    │
                    └──────┬──────┘
                           │ (2)
                           ▼
                    ┌─────────────┐
                    │    quant    │
                    │   H_quant   │
                    └──────┬──────┘
                           │ (3)
                           ▼
                    ┌─────────────┐
                    │   bundle    │
                    │      R      │
                    └──────┬──────┘
                           │ (4)
                           ▼
                    ┌─────────────┐
                    │  inference  │
                    │   H_pred    │
                    └──────┬──────┘
                           │ (5)
                           ▼
                    ┌─────────────┐
                    │   ledger    │
                    │    L_n      │
                    └─────────────┘

Bindings:
(1) training.data_root == data.M_data
(2) quant.input_hash == training.final_weights_hash
(3) bundle.quant_cert_hash == quant.certificate_hash
(4) inference.bundle_root == bundle.R
(5) ledger.bundle_root == bundle.R ∧ ledger.policy_hash == H(policy)
```

### §9.3 Binding Predicates

**Data → Training:**
```
VALID_BINDING_DT(artifacts) ≡
    artifacts.training.proof.data_root == artifacts.data.M_data
```

**Training → Quant:**
```
VALID_BINDING_TQ(artifacts) ≡
    artifacts.quant.certificate.input_hash == 
    artifacts.training.proof.final_weights_hash
```

**Quant → Bundle:**
```
VALID_BINDING_QB(artifacts) ≡
    artifacts.bundle.manifest.quant_cert_hash == 
    artifacts.quant.certificate.certificate_hash
```

**Bundle → Inference:**
```
VALID_BINDING_BI(artifacts) ≡
    artifacts.inference.bundle_root == artifacts.bundle.attestation_root
```

**Bundle → Ledger:**
```
VALID_BINDING_BL(artifacts) ≡
    artifacts.ledger.bundle_root == artifacts.bundle.attestation_root
```

**Policy → Ledger:**
```
VALID_BINDING_PL(artifacts) ≡
    artifacts.ledger.policy_hash == H(JCS_canonicalize(artifacts.policy))
```

### §9.4 Complete Binding Predicate

```
VALID_BINDING(artifacts) ≡
    VALID_BINDING_DT(artifacts) ∧
    VALID_BINDING_TQ(artifacts) ∧
    VALID_BINDING_QB(artifacts) ∧
    VALID_BINDING_BI(artifacts) ∧
    VALID_BINDING_BL(artifacts) ∧
    VALID_BINDING_PL(artifacts)
```

### §9.5 Binding Evidence

```c
typedef struct {
    const char *from;                   /* Source artifact */
    const char *to;                     /* Target artifact */
    const char *field;                  /* Field name */
    uint8_t expected[32];               /* Expected hash */
    uint8_t actual[32];                 /* Actual hash */
    bool valid;                         /* Hashes match */
} cv_binding_evidence_t;
```

### §9.6 Verification Algorithm

```
cv_verify_binding(artifacts, bindings[], faults):
    INPUT: all artifacts
    OUTPUT: (valid, bindings[6])
    
    all_valid ← true
    
    /* (1) Data → Training */
    bindings[0].from ← "data"
    bindings[0].to ← "training"
    bindings[0].field ← "data_root"
    bindings[0].expected ← artifacts.data.M_data
    bindings[0].actual ← artifacts.training.proof.data_root
    bindings[0].valid ← (bindings[0].expected == bindings[0].actual)
    all_valid ← all_valid ∧ bindings[0].valid
    
    /* (2) Training → Quant */
    bindings[1].from ← "training"
    bindings[1].to ← "quant"
    bindings[1].field ← "weights_hash"
    bindings[1].expected ← artifacts.training.proof.final_weights_hash
    bindings[1].actual ← artifacts.quant.certificate.input_hash
    bindings[1].valid ← (bindings[1].expected == bindings[1].actual)
    all_valid ← all_valid ∧ bindings[1].valid
    
    /* (3) Quant → Bundle */
    bindings[2].from ← "quant"
    bindings[2].to ← "bundle"
    bindings[2].field ← "certificate_hash"
    bindings[2].expected ← artifacts.quant.certificate.certificate_hash
    bindings[2].actual ← artifacts.bundle.manifest.quant_cert_hash
    bindings[2].valid ← (bindings[2].expected == bindings[2].actual)
    all_valid ← all_valid ∧ bindings[2].valid
    
    /* (4) Bundle → Inference */
    bindings[3].from ← "bundle"
    bindings[3].to ← "inference"
    bindings[3].field ← "attestation_root"
    bindings[3].expected ← artifacts.bundle.attestation_root
    bindings[3].actual ← artifacts.inference.bundle_root
    bindings[3].valid ← (bindings[3].expected == bindings[3].actual)
    all_valid ← all_valid ∧ bindings[3].valid
    
    /* (5) Bundle → Ledger */
    bindings[4].from ← "bundle"
    bindings[4].to ← "ledger"
    bindings[4].field ← "bundle_root"
    bindings[4].expected ← artifacts.bundle.attestation_root
    bindings[4].actual ← artifacts.ledger.bundle_root
    bindings[4].valid ← (bindings[4].expected == bindings[4].actual)
    all_valid ← all_valid ∧ bindings[4].valid
    
    /* (6) Policy → Ledger */
    bindings[5].from ← "policy"
    bindings[5].to ← "ledger"
    bindings[5].field ← "policy_hash"
    policy_canonical ← cv_jcs_canonicalize(artifacts.policy, faults)
    bindings[5].expected ← H(policy_canonical)
    bindings[5].actual ← artifacts.ledger.policy_hash
    bindings[5].valid ← (bindings[5].expected == bindings[5].actual)
    all_valid ← all_valid ∧ bindings[5].valid
    
    RETURN all_valid
```

---

## §10 Verification Report Structure

### §10.1 Report Format

```c
typedef struct {
    /* Header */
    char version[16];                   /* "1.0.0" */
    cv_mode_t mode;                     /* HASH_ONLY or FULL_REPLAY */
    char platform[32];                  /* "x86_64", "aarch64", "riscv64" */
    uint64_t timestamp;                 /* Verification time */
    uint8_t verifier_hash[32];          /* H_V — hash of verifier binary */
    
    /* Stage results */
    cv_stage_result_t stages[7];
    uint32_t stages_passed;
    
    /* Binding results */
    cv_binding_evidence_t bindings[6];
    uint32_t bindings_passed;
    
    /* Summary */
    bool pipeline_valid;
    uint8_t report_hash[32];            /* H(this report) */
} cv_report_t;

typedef struct {
    cv_stage_t stage;
    bool valid;
    cv_evidence_t evidence;
    uint64_t duration_us;
} cv_stage_result_t;
```

### §10.2 Report Hash

The report itself is hashed for integrity:

```
H_report = H("CV:REPORT:v1" ∥ version ∥ mode ∥ platform ∥ timestamp ∥
             verifier_hash ∥ stages[0..6] ∥ bindings[0..5] ∥ pipeline_valid)
```

The inclusion of `verifier_hash` in the report hash creates a complete trust chain: the report commits to which verifier produced it.

### §10.3 JSON Output Format

```json
{
    "version": "1.0.0",
    "mode": "HASH_ONLY",
    "platform": "x86_64",
    "timestamp": "2026-01-19T17:00:00Z",
    "verifier_hash": "a1b2c3d4...",
    "stages": [
        {
            "name": "data",
            "valid": true,
            "evidence": {
                "type": "hash",
                "expected": "abcd1234...",
                "computed": "abcd1234...",
                "match": true
            },
            "duration_us": 1234
        },
        ...
    ],
    "bindings": [
        {
            "from": "data",
            "to": "training",
            "field": "data_root",
            "expected": "abcd1234...",
            "actual": "abcd1234...",
            "valid": true
        },
        ...
    ],
    "pipeline_valid": true,
    "report_hash": "5678efgh..."
}
```

---

## §11 Full Replay Verification

### §11.1 Overview

Full replay mode re-executes the entire pipeline and compares results against recorded artifacts. This provides the strongest possible verification guarantee.

**Critical Constraints:**

1. **No Floating-Point:** All replay stages SHALL execute without floating-point arithmetic. All numerical operations MUST use fixed-point or integer math identical to their certifiable-* counterparts. This prevents "optimizations" that would break bit-identity.

2. **Canonical Ordering:** All replay inputs SHALL be processed in lexicographically increasing order of their canonical identifiers (epoch, batch_idx, sample_idx, seq). Replay order SHALL NOT depend on container, filesystem, or map iteration order. This prevents subtle nondeterminism from artifact loading.

### §11.2 Replay Mode Enum

```c
typedef enum {
    CV_MODE_HASH_ONLY = 0,              /* Chain verification only */
    CV_MODE_FULL_REPLAY = 1             /* Complete deterministic replay */
} cv_mode_t;
```

### §11.3 Replay Context

```c
typedef struct {
    /* Configuration */
    cv_mode_t mode;
    const char *data_path;
    const char *policy_path;
    
    /* Intermediate state (passed between stages) */
    ct_dataset_t dataset;
    ct_batch_t *batches;
    uint32_t batch_count;
    ct_model_fp32_t model_fp32;
    ct_model_q16_t model_q16;
    cq_certificate_t quant_cert;
    cd_bundle_t bundle;
    ci_output_t *predictions;
    uint32_t prediction_count;
    cm_ledger_ctx_t ledger;
    
    /* Evidence collection */
    cv_replay_evidence_t replay_evidence[7];
} cv_replay_ctx_t;
```

### §11.4 Stage 1: Data Replay

```
REPLAY_DATA(config, M_expected, ctx, evidence, faults):
    INPUT: config with data_path, M_expected from artifacts
    OUTPUT: (valid, ctx.batches, evidence)
    
    /* Load raw data */
    ctx.dataset ← ct_load_csv(config.data_path, faults)
    IF faults.any:
        RETURN (false, "data load failed")
    
    /* Create batches */
    ctx.batches, ctx.batch_count ← ct_create_batches(
        ctx.dataset, config.batch_size, config.seed, faults)
    
    /* Compute Merkle root */
    leaf_hashes ← ALLOCATE[ctx.batch_count]
    FOR i ← 0 TO ctx.batch_count - 1:
        leaf_hashes[i] ← cv_hash_batch(ctx.batches[i], faults)
    
    M_computed ← cv_merkle_root(leaf_hashes, ctx.batch_count, faults)
    
    evidence.stage ← CV_STAGE_DATA
    evidence.expected ← M_expected
    evidence.computed ← M_computed
    evidence.match ← (M_computed == M_expected)
    evidence.steps_verified ← ctx.batch_count
    
    RETURN evidence.match
```

### §11.5 Stage 2: Training Replay

```
REPLAY_TRAINING(ctx, proof_expected, evidence, faults):
    INPUT: ctx with batches, proof_expected from artifacts
    OUTPUT: (valid, ctx.model_fp32, evidence)
    
    /* Initialize weights */
    ctx.model_fp32 ← ct_init_weights(proof_expected.hyperparams, faults)
    
    /* Verify initial weights hash */
    H_W ← H(ct_serialize_weights(ctx.model_fp32))
    IF H_W ≠ proof_expected.initial_weights_hash:
        evidence.match ← false
        RETURN false
    
    /* Replay training steps */
    T ← proof_expected.epochs × proof_expected.batches_per_epoch
    step_idx ← 0
    
    FOR epoch ← 0 TO proof_expected.epochs - 1:
        FOR batch_idx ← 0 TO proof_expected.batches_per_epoch - 1:
            /* Execute training step */
            batch ← ctx.batches[batch_idx]
            ctx.model_fp32, loss ← ct_training_step(
                ctx.model_fp32, batch, proof_expected.hyperparams, faults)
            
            /* Verify against recorded step */
            H_W ← H(ct_serialize_weights(ctx.model_fp32))
            expected_step ← proof_expected.steps[step_idx]
            
            IF H_W ≠ expected_step.weights_hash:
                evidence.stage ← CV_STAGE_TRAINING
                evidence.expected ← expected_step.weights_hash
                evidence.computed ← H_W
                evidence.match ← false
                evidence.steps_verified ← step_idx
                RETURN false
            
            step_idx ← step_idx + 1
    
    evidence.stage ← CV_STAGE_TRAINING
    evidence.expected ← proof_expected.final_weights_hash
    evidence.computed ← H_W
    evidence.match ← (H_W == proof_expected.final_weights_hash)
    evidence.steps_verified ← T
    
    RETURN evidence.match
```

### §11.6 Stage 3: Quantization Replay

```
REPLAY_QUANT(ctx, cert_expected, evidence, faults):
    INPUT: ctx with model_fp32, cert_expected from artifacts
    OUTPUT: (valid, ctx.model_q16, ctx.quant_cert, evidence)
    
    /* Verify input hash */
    H_input ← H(ct_serialize_weights(ctx.model_fp32))
    IF H_input ≠ cert_expected.input_hash:
        evidence.match ← false
        RETURN false
    
    /* Execute quantization */
    ctx.model_q16, ctx.quant_cert ← cq_quantize(ctx.model_fp32, faults)
    
    /* Verify output hash */
    H_output ← H(ct_serialize_weights_q16(ctx.model_q16))
    
    /* Verify certificate hash */
    H_cert ← cv_hash_certificate(ctx.quant_cert, faults)
    
    evidence.stage ← CV_STAGE_QUANT
    evidence.expected ← cert_expected.certificate_hash
    evidence.computed ← H_cert
    evidence.match ← (H_output == cert_expected.output_hash) ∧
                     (H_cert == cert_expected.certificate_hash)
    evidence.steps_verified ← cert_expected.layer_count
    
    RETURN evidence.match
```

### §11.7 Stage 4: Deploy Replay

```
REPLAY_DEPLOY(ctx, bundle_expected, evidence, faults):
    INPUT: ctx with model_q16 and quant_cert, bundle_expected from artifacts
    OUTPUT: (valid, ctx.bundle, evidence)
    
    /* Create bundle */
    manifest ← cd_create_manifest(ctx.model_q16, ctx.quant_cert, 
                                  bundle_expected.manifest.model_name)
    ctx.bundle ← cd_create_bundle(manifest, ctx.model_q16, ctx.quant_cert, faults)
    
    /* Verify attestation root */
    R_computed ← ctx.bundle.attestation_root
    
    evidence.stage ← CV_STAGE_DEPLOY
    evidence.expected ← bundle_expected.attestation_root
    evidence.computed ← R_computed
    evidence.match ← (R_computed == bundle_expected.attestation_root)
    evidence.steps_verified ← bundle_expected.manifest.entry_count
    
    RETURN evidence.match
```

### §11.8 Stage 5: Inference Replay

```
REPLAY_INFERENCE(ctx, inference_expected, test_inputs, evidence, faults):
    INPUT: ctx with bundle, inference_expected from artifacts, test_inputs
    OUTPUT: (valid, ctx.predictions, evidence)
    
    n ← |test_inputs|
    ctx.predictions ← ALLOCATE[n]
    ctx.prediction_count ← n
    
    /* Run inference on all test inputs */
    FOR i ← 0 TO n - 1:
        ctx.predictions[i] ← ci_inference(ctx.bundle, test_inputs[i], faults)
    
    /* Compute predictions hash */
    H_pred ← cv_hash_predictions(ctx.predictions, n, faults)
    
    evidence.stage ← CV_STAGE_INFERENCE
    evidence.expected ← inference_expected.H_pred
    evidence.computed ← H_pred
    evidence.match ← (H_pred == inference_expected.H_pred)
    evidence.steps_verified ← n
    
    RETURN evidence.match
```

### §11.9 Stage 6: Monitor Replay

```
REPLAY_MONITOR(ctx, ledger_expected, policy, evidence, faults):
    INPUT: ctx with bundle and predictions, ledger_expected, policy
    OUTPUT: (valid, ctx.ledger, evidence)
    
    /* Initialize ledger */
    cm_ledger_init(ctx.ledger)
    cm_ledger_genesis(ctx.ledger, ctx.bundle.attestation_root, 
                      H(JCS(policy)), faults)
    
    /* Replay all monitoring events */
    /* This reconstructs the ledger from inference results */
    FOR i ← 0 TO ctx.prediction_count - 1:
        cm_monitor_inference(ctx.ledger, ctx.predictions[i], policy, faults)
    
    /* Get final digest */
    L_n_computed ← cm_ledger_get_digest(ctx.ledger)
    
    evidence.stage ← CV_STAGE_MONITOR
    evidence.expected ← ledger_expected.L_n_expected
    evidence.computed ← L_n_computed
    evidence.match ← (L_n_computed == ledger_expected.L_n_expected)
    evidence.steps_verified ← ctx.ledger.seq_next
    
    RETURN evidence.match
```

### §11.10 Full Replay Orchestration

**Canonical Ordering Enforcement:**

Before replay begins, all artifact collections SHALL be sorted:
- Batches: by (epoch, batch_idx)
- Training steps: by (epoch, batch_idx) 
- Predictions: by sample_idx
- Ledger entries: by seq

This sorting MUST use a stable, deterministic comparator. The sorted order becomes the replay order.

```
cv_verify_full_replay(config, artifacts, report, faults):
    INPUT: config, all artifacts
    OUTPUT: report with replay evidence
    
    ctx ← cv_replay_ctx_init()
    report.mode ← CV_MODE_FULL_REPLAY
    report.platform ← cv_get_platform()
    report.timestamp ← cv_get_timestamp()
    
    /* Stage 1: Data */
    start ← cv_get_time_us()
    valid ← REPLAY_DATA(config, artifacts.data.M_data, ctx, 
                        report.stages[0].evidence, faults)
    report.stages[0].duration_us ← cv_get_time_us() - start
    report.stages[0].valid ← valid
    IF NOT valid: GOTO finalize
    
    /* Stage 2: Training */
    start ← cv_get_time_us()
    valid ← REPLAY_TRAINING(ctx, artifacts.training.proof,
                            report.stages[1].evidence, faults)
    report.stages[1].duration_us ← cv_get_time_us() - start
    report.stages[1].valid ← valid
    IF NOT valid: GOTO finalize
    
    /* Stage 3: Quant */
    start ← cv_get_time_us()
    valid ← REPLAY_QUANT(ctx, artifacts.quant.certificate,
                         report.stages[2].evidence, faults)
    report.stages[2].duration_us ← cv_get_time_us() - start
    report.stages[2].valid ← valid
    IF NOT valid: GOTO finalize
    
    /* Stage 4: Deploy */
    start ← cv_get_time_us()
    valid ← REPLAY_DEPLOY(ctx, artifacts.bundle,
                          report.stages[3].evidence, faults)
    report.stages[3].duration_us ← cv_get_time_us() - start
    report.stages[3].valid ← valid
    IF NOT valid: GOTO finalize
    
    /* Stage 5: Inference */
    start ← cv_get_time_us()
    valid ← REPLAY_INFERENCE(ctx, artifacts.inference, config.test_inputs,
                             report.stages[4].evidence, faults)
    report.stages[4].duration_us ← cv_get_time_us() - start
    report.stages[4].valid ← valid
    IF NOT valid: GOTO finalize
    
    /* Stage 6: Monitor */
    start ← cv_get_time_us()
    valid ← REPLAY_MONITOR(ctx, artifacts.ledger, config.policy,
                           report.stages[5].evidence, faults)
    report.stages[5].duration_us ← cv_get_time_us() - start
    report.stages[5].valid ← valid
    
finalize:
    /* Count passed stages */
    report.stages_passed ← 0
    FOR i ← 0 TO 5:
        IF report.stages[i].valid:
            report.stages_passed ← report.stages_passed + 1
    
    /* Verify bindings (same as hash-only mode) */
    cv_verify_binding(artifacts, report.bindings, faults)
    report.bindings_passed ← count(b.valid for b in report.bindings)
    
    /* Final verdict */
    report.pipeline_valid ← (report.stages_passed == 6) ∧ 
                            (report.bindings_passed == 6)
    
    /* Compute report hash */
    report.report_hash ← cv_hash_report(report, faults)
    
    RETURN report.pipeline_valid
```

---

## §12 Computational Complexity

### §12.1 Hash-Only Mode

| Verification | Time | Space |
|--------------|------|-------|
| Data provenance | O(n) where n = batches | O(log n) for Merkle |
| Training proof | O(T) where T = steps | O(1) |
| Quant certificate | O(L) where L = layers | O(1) |
| Bundle attestation | O(E) where E = entries | O(1) |
| Inference hash | O(P) where P = predictions | O(1) |
| Ledger chain | O(M) where M = entries | O(1) |
| Cross-binding | O(1) | O(1) |
| **Total** | O(n + T + L + E + P + M) | O(log n) |

### §12.2 Full Replay Mode

| Verification | Time | Space |
|--------------|------|-------|
| Data replay | O(S) where S = samples | O(S) |
| Training replay | O(T × B × W) | O(W) where W = weights |
| Quant replay | O(W) | O(W) |
| Deploy replay | O(W) | O(W) |
| Inference replay | O(P × W) | O(W) |
| Monitor replay | O(P) | O(1) |
| **Total** | O(T × B × W + P × W) | O(S + W) |

### §12.3 Practical Estimates

For a typical model (784→64→10, 60k samples, 10 epochs):
- **Hash-only:** ~100ms
- **Full replay:** ~10-60 minutes (depending on hardware)

---

## §13 Determinism Guarantees

### §13.1 Platform Independence

All verification operations are deterministic and platform-independent:

1. **No floating-point** — All arithmetic is fixed-point or integer
2. **No data-dependent branching** — Same code path for all inputs
3. **Deterministic hashing** — SHA-256 with fixed implementation
4. **Little-endian serialization** — Explicit byte order

### §13.2 Verification Identity Theorem

```
∀ platforms A, B:
    ∀ artifacts X:
        cv_verify(X, mode) on A == cv_verify(X, mode) on B
```

This holds for both `CV_MODE_HASH_ONLY` and `CV_MODE_FULL_REPLAY`.

### §13.3 Replay Identity Theorem

```
∀ platforms A, B:
    ∀ config C:
        REPLAY(C) on A produces artifacts X_A
        REPLAY(C) on B produces artifacts X_B
        ⟹ X_A == X_B (bit-identical)
```

This is the fundamental guarantee that enables cross-platform verification.

---

## §14 Error Handling

### §14.1 Fault Propagation

All verification functions accept and propagate fault flags:

```c
ct_result_t cv_verify_*(artifacts, evidence, ct_fault_flags_t *faults);
```

### §14.2 Verification Failures vs Faults

| Condition | Result | Fault Flag |
|-----------|--------|------------|
| Hash mismatch | `valid = false` | None |
| Missing artifact | `CT_ERR_NULL` | None |
| Corrupt data | `CT_ERR_DOMAIN` | `domain = 1` |
| Memory exhausted | `CT_ERR_OVERFLOW` | `overflow = 1` |
| Hash computation error | `CT_ERR_HASH` | `hash_fail = 1` |

### §14.3 Partial Verification

If verification fails at stage N, the report includes:
- Stages 0..N-1: Valid results
- Stage N: Failure details
- Stages N+1..6: Not attempted

---

## Appendix A: Hash Domain Separation Tags

| Tag | Length | Usage |
|-----|--------|-------|
| `"CT:BATCH:v1"` | 11 | Batch hashing |
| `"CT:MERKLE:v1"` | 12 | Merkle internal nodes |
| `"CT:TRAINING:GENESIS:v1"` | 22 | Training genesis |
| `"CT:TRAINING:STEP:v1"` | 19 | Training step |
| `"CT:TRAINING:v1"` | 14 | Training chain |
| `"CQ:CERT:v1"` | 10 | Quantization certificate |
| `"CD:MANIFEST:v1"` | 14 | Bundle manifest |
| `"CD:ATTEST:v1"` | 12 | Attestation root |
| `"CI:PREDICTIONS:v1"` | 17 | Inference predictions |
| `"CM:LEDGER:GENESIS:v1"` | 20 | Ledger genesis |
| `"CM:LEDGER:ENTRY:v1"` | 18 | Ledger entry |
| `"CM:LEDGER:v1"` | 12 | Ledger chain |
| `"CV:REPORT:v1"` | 12 | Verification report |

All tags are ASCII strings, NOT null-terminated in the hash preimage.

---

## Appendix B: Serialization Formats

### B.1 Integer Serialization

All integers serialized as little-endian:

```
serialize_u32(x): [x & 0xFF, (x >> 8) & 0xFF, (x >> 16) & 0xFF, (x >> 24) & 0xFF]
serialize_u64(x): serialize_u32(x & 0xFFFFFFFF) ∥ serialize_u32(x >> 32)
serialize_i32(x): serialize_u32((uint32_t)x)  /* Two's complement */
```

### B.2 Hash Serialization

Hashes are serialized as 32 raw bytes (not hex-encoded).

### B.3 Array Serialization

Arrays are serialized as:
```
serialize_array(arr, n): serialize_u32(n) ∥ arr[0] ∥ arr[1] ∥ ... ∥ arr[n-1]
```

---

## Appendix C: Test Vectors

### C.1 Hash Domain Separation

```
Input: "CT:BATCH:v1" ∥ [0x00, 0x00, 0x00, 0x00] ∥ [0x00, 0x00, 0x00, 0x00] ∥ 
       [0x01, 0x00, 0x00, 0x00] ∥ [sample_bytes]
       
Where sample_bytes = 784 bytes of 0x00

Expected H_batch = [to be computed on reference implementation]
```

### C.2 Merkle Root (2 leaves)

```
Input: h₀ = 0x0000...0000 (32 bytes)
       h₁ = 0xFFFF...FFFF (32 bytes)
       
Expected M = H("CT:MERKLE:v1" ∥ h₀ ∥ h₁)
           = [to be computed on reference implementation]
```

### C.3 Ledger Genesis

```
Input: R = 0x0001...001F (32 bytes, i = byte value)
       H_P = 0xFF00...FF1F (32 bytes)
       
Expected L₀ = H("CM:LEDGER:GENESIS:v1" ∥ R ∥ H_P)
            = [to be computed on reference implementation]
```

### C.4 Full Pipeline Test Vector

A complete set of test artifacts with expected hashes will be provided in:
- `test_data/golden_pipeline.json`

This enables verification of the verification implementation itself.

---

## Appendix D: Implementation Checklist

### D.1 Required Functions

```
□ cv_verify_data()
□ cv_verify_training_hash()
□ cv_verify_quant_hash()
□ cv_verify_bundle()
□ cv_verify_inference_hash()
□ cv_verify_ledger()
□ cv_verify_binding()
□ cv_verify_all()           /* Hash-only orchestration */
□ cv_verify_full_replay()   /* Full replay orchestration */
□ cv_write_report()
□ cv_compare_golden()
```

### D.2 Required Helpers

```
□ cv_hash_batch()
□ cv_merkle_root()
□ cv_hash_training_step()
□ cv_hash_certificate()
□ cv_jcs_canonicalize()
□ cv_serialize_entry()
□ cv_hash_predictions()
□ cv_hash_report()
□ cv_get_platform()
□ cv_get_timestamp()
□ cv_get_time_us()
```

### D.3 Test Suites Required

```
□ test_provenance.c      — Data Merkle verification
□ test_training.c        — Training proof verification
□ test_quant.c           — Quant certificate verification
□ test_bundle.c          — Bundle attestation verification
□ test_inference.c       — Inference hash verification
□ test_ledger.c          — Ledger chain verification
□ test_binding.c         — Cross-artifact binding
□ test_replay.c          — Full replay (integration)
□ test_bit_identity.c    — Cross-platform determinism
```

---

## Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-19 | William Murray | Initial draft |

---

**Document Status:** Draft — Pending implementation and test vector generation.

**Traceability:** All code in `certifiable-verify/src/` SHALL reference this document via `@traceability CV-MATH-001 §N.N` comments.

---

*Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.*
