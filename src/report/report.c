/**
 * @file report.c
 * @brief Verification report generation
 * @traceability CV-MATH-001 S10
 *
 * Generates JSON verification reports with stage results,
 * binding evidence, and report hash for integrity.
 *
 * Copyright 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_verify.h"
#include "cv_hash.h"
#include "cv_serialize.h"
#include <stdio.h>
#include <string.h>

/*============================================================================
 * Report Version
 *============================================================================*/

#define CV_REPORT_VERSION "1.0.0"

/*============================================================================
 * Platform Detection
 *============================================================================*/

static void cv_get_platform_string(char *out, size_t max_len)
{
#if defined(__linux__)
    #if defined(__x86_64__)
        snprintf(out, max_len, "linux-x86_64");
    #elif defined(__aarch64__)
        snprintf(out, max_len, "linux-aarch64");
    #else
        snprintf(out, max_len, "linux-unknown");
    #endif
#elif defined(__APPLE__)
    #if defined(__arm64__)
        snprintf(out, max_len, "darwin-arm64");
    #else
        snprintf(out, max_len, "darwin-x86_64");
    #endif
#else
    snprintf(out, max_len, "unknown");
#endif
}

/*============================================================================
 * JSON Helpers (minimal, no external dependencies)
 *============================================================================*/

typedef struct {
    char *buf;
    size_t capacity;
    size_t len;
    bool overflow;
} cv_json_buf_t;

static void json_init(cv_json_buf_t *j, char *buf, size_t capacity)
{
    j->buf = buf;
    j->capacity = capacity;
    j->len = 0;
    j->overflow = false;
    if (capacity > 0) {
        buf[0] = '\0';
    }
}

static void json_append(cv_json_buf_t *j, const char *str)
{
    size_t str_len = strlen(str);
    
    if (j->overflow || j->len + str_len >= j->capacity) {
        j->overflow = true;
        return;
    }
    
    memcpy(j->buf + j->len, str, str_len);
    j->len += str_len;
    j->buf[j->len] = '\0';
}

static void json_append_char(cv_json_buf_t *j, char c)
{
    if (j->overflow || j->len + 1 >= j->capacity) {
        j->overflow = true;
        return;
    }
    
    j->buf[j->len++] = c;
    j->buf[j->len] = '\0';
}

static void json_append_quoted(cv_json_buf_t *j, const char *str)
{
    json_append_char(j, '"');
    json_append(j, str);
    json_append_char(j, '"');
}

static void json_append_key(cv_json_buf_t *j, const char *key)
{
    json_append_quoted(j, key);
    json_append_char(j, ':');
}

static void json_append_uint(cv_json_buf_t *j, uint64_t val)
{
    char num[32];
    snprintf(num, sizeof(num), "%lu", (unsigned long)val);
    json_append(j, num);
}

static void json_append_bool(cv_json_buf_t *j, bool val)
{
    json_append(j, val ? "true" : "false");
}

static void json_append_hash(cv_json_buf_t *j, const uint8_t hash[32])
{
    char hex[65];
    cv_hash_to_hex(hash, hex);
    json_append_quoted(j, hex);
}

/*============================================================================
 * Report Initialization
 *============================================================================*/

cv_result_t cv_report_init(cv_report_t *report,
                           cv_mode_t mode,
                           const uint8_t verifier_hash[32])
{
    if (!report) {
        return CV_ERR_NULL;
    }

    memset(report, 0, sizeof(*report));
    
    strncpy(report->version, CV_REPORT_VERSION, sizeof(report->version) - 1);
    report->mode = mode;
    cv_get_platform_string(report->platform, sizeof(report->platform));
    report->timestamp = 0;  /* Caller should set */
    
    if (verifier_hash) {
        cv_hash_copy(report->verifier_hash, verifier_hash);
    } else {
        cv_hash_zero(report->verifier_hash);
    }
    
    report->stages_passed = 0;
    report->bindings_passed = 0;
    report->pipeline_valid = false;

    return CV_OK;
}

/*============================================================================
 * Add Stage Result
 *============================================================================*/

cv_result_t cv_report_add_stage(cv_report_t *report,
                                 const cv_stage_result_t *stage_result)
{
    cv_stage_t stage;

    if (!report || !stage_result) {
        return CV_ERR_NULL;
    }

    stage = stage_result->stage;
    if (stage >= CV_STAGE_COUNT) {
        return CV_ERR_DOMAIN;
    }

    report->stages[stage] = *stage_result;
    
    if (stage_result->valid) {
        report->stages_passed++;
    }

    return CV_OK;
}

/*============================================================================
 * Add Binding Results
 *============================================================================*/

cv_result_t cv_report_add_bindings(cv_report_t *report,
                                    const cv_binding_evidence_t bindings[CV_BINDING_COUNT],
                                    uint32_t bindings_passed)
{
    uint32_t i;

    if (!report || !bindings) {
        return CV_ERR_NULL;
    }

    for (i = 0; i < CV_BINDING_COUNT; i++) {
        report->bindings[i] = bindings[i];
    }
    
    report->bindings_passed = bindings_passed;

    return CV_OK;
}

/*============================================================================
 * Finalize Report
 *============================================================================*/

cv_result_t cv_report_finalize(cv_report_t *report,
                                uint64_t timestamp,
                                cv_fault_flags_t *faults)
{
    uint8_t preimage[4096];
    cv_buffer_t buf;
    uint32_t i;

    if (!report || !faults) {
        return CV_ERR_NULL;
    }

    report->timestamp = timestamp;
    
    /* Determine overall validity */
    report->pipeline_valid = (report->stages_passed == CV_STAGE_COUNT - 1) &&  /* Exclude VERIFY stage */
                             (report->bindings_passed == CV_BINDING_COUNT);

    /* Compute report hash */
    cv_buffer_init(&buf, preimage, sizeof(preimage));
    cv_buffer_append_str(&buf, CV_TAG_REPORT);
    cv_buffer_append_str(&buf, report->version);
    cv_buffer_append_u32(&buf, (uint32_t)report->mode);
    cv_buffer_append_str(&buf, report->platform);
    cv_buffer_append_u64(&buf, report->timestamp);
    cv_buffer_append_hash(&buf, report->verifier_hash);

    /* Append stage results */
    for (i = 0; i < CV_STAGE_COUNT; i++) {
        cv_buffer_append_u32(&buf, (uint32_t)report->stages[i].stage);
        cv_buffer_append_u32(&buf, report->stages[i].valid ? 1 : 0);
    }

    /* Append binding results */
    for (i = 0; i < CV_BINDING_COUNT; i++) {
        cv_buffer_append_u32(&buf, report->bindings[i].valid ? 1 : 0);
    }

    cv_buffer_append_u32(&buf, report->pipeline_valid ? 1 : 0);

    if (buf.overflow) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    return cv_sha256(buf.data, buf.len, report->report_hash, faults);
}

/*============================================================================
 * Generate JSON Report
 *============================================================================*/

static const char *stage_name(cv_stage_t stage)
{
    switch (stage) {
        case CV_STAGE_DATA:      return "data";
        case CV_STAGE_TRAINING:  return "training";
        case CV_STAGE_QUANT:     return "quant";
        case CV_STAGE_DEPLOY:    return "deploy";
        case CV_STAGE_INFERENCE: return "inference";
        case CV_STAGE_MONITOR:   return "monitor";
        case CV_STAGE_VERIFY:    return "verify";
        default:                 return "unknown";
    }
}

cv_result_t cv_report_to_json(const cv_report_t *report,
                               char *json_out,
                               size_t json_capacity,
                               size_t *json_len_out)
{
    cv_json_buf_t j;
    uint32_t i;

    if (!report || !json_out) {
        return CV_ERR_NULL;
    }

    json_init(&j, json_out, json_capacity);

    json_append(&j, "{\n");

    /* Header */
    json_append(&j, "  ");
    json_append_key(&j, "version");
    json_append_quoted(&j, report->version);
    json_append(&j, ",\n");

    json_append(&j, "  ");
    json_append_key(&j, "mode");
    json_append_quoted(&j, report->mode == CV_MODE_HASH_ONLY ? "hash_only" : "full_replay");
    json_append(&j, ",\n");

    json_append(&j, "  ");
    json_append_key(&j, "platform");
    json_append_quoted(&j, report->platform);
    json_append(&j, ",\n");

    json_append(&j, "  ");
    json_append_key(&j, "timestamp");
    json_append_uint(&j, report->timestamp);
    json_append(&j, ",\n");

    json_append(&j, "  ");
    json_append_key(&j, "verifier_hash");
    json_append_hash(&j, report->verifier_hash);
    json_append(&j, ",\n");

    /* Stages */
    json_append(&j, "  ");
    json_append_key(&j, "stages");
    json_append(&j, "{\n");

    for (i = 0; i < CV_STAGE_COUNT; i++) {
        json_append(&j, "    ");
        json_append_key(&j, stage_name((cv_stage_t)i));
        json_append(&j, "{\n");

        json_append(&j, "      ");
        json_append_key(&j, "valid");
        json_append_bool(&j, report->stages[i].valid);
        json_append(&j, ",\n");

        json_append(&j, "      ");
        json_append_key(&j, "duration_us");
        json_append_uint(&j, report->stages[i].duration_us);
        json_append(&j, "\n");

        json_append(&j, "    }");
        if (i < CV_STAGE_COUNT - 1) {
            json_append_char(&j, ',');
        }
        json_append_char(&j, '\n');
    }

    json_append(&j, "  },\n");

    /* Bindings */
    json_append(&j, "  ");
    json_append_key(&j, "bindings");
    json_append(&j, "[\n");

    for (i = 0; i < CV_BINDING_COUNT; i++) {
        const cv_binding_evidence_t *b = &report->bindings[i];
        
        json_append(&j, "    {\n");

        json_append(&j, "      ");
        json_append_key(&j, "from");
        json_append_quoted(&j, b->from ? b->from : "");
        json_append(&j, ",\n");

        json_append(&j, "      ");
        json_append_key(&j, "to");
        json_append_quoted(&j, b->to ? b->to : "");
        json_append(&j, ",\n");

        json_append(&j, "      ");
        json_append_key(&j, "field");
        json_append_quoted(&j, b->field ? b->field : "");
        json_append(&j, ",\n");

        json_append(&j, "      ");
        json_append_key(&j, "valid");
        json_append_bool(&j, b->valid);
        json_append(&j, "\n");

        json_append(&j, "    }");
        if (i < CV_BINDING_COUNT - 1) {
            json_append_char(&j, ',');
        }
        json_append_char(&j, '\n');
    }

    json_append(&j, "  ],\n");

    /* Summary */
    json_append(&j, "  ");
    json_append_key(&j, "stages_passed");
    json_append_uint(&j, report->stages_passed);
    json_append(&j, ",\n");

    json_append(&j, "  ");
    json_append_key(&j, "bindings_passed");
    json_append_uint(&j, report->bindings_passed);
    json_append(&j, ",\n");

    json_append(&j, "  ");
    json_append_key(&j, "pipeline_valid");
    json_append_bool(&j, report->pipeline_valid);
    json_append(&j, ",\n");

    json_append(&j, "  ");
    json_append_key(&j, "report_hash");
    json_append_hash(&j, report->report_hash);
    json_append(&j, "\n");

    json_append(&j, "}\n");

    if (j.overflow) {
        return CV_ERR_OVERFLOW;
    }

    if (json_len_out) {
        *json_len_out = j.len;
    }

    return CV_OK;
}

/*============================================================================
 * Report Verification
 *============================================================================*/

cv_result_t cv_report_verify_hash(const cv_report_t *report,
                                   bool *valid_out,
                                   cv_fault_flags_t *faults)
{
    cv_report_t temp_report;
    uint8_t computed_hash[32];

    if (!report || !valid_out || !faults) {
        return CV_ERR_NULL;
    }

    /* Copy report and recompute hash */
    temp_report = *report;
    cv_hash_zero(temp_report.report_hash);

    cv_result_t rc = cv_report_finalize(&temp_report, report->timestamp, faults);
    if (rc != CV_OK) {
        return rc;
    }

    cv_hash_copy(computed_hash, temp_report.report_hash);
    *valid_out = cv_hash_equal(computed_hash, report->report_hash);

    return CV_OK;
}

/*============================================================================
 * Summary Helpers
 *============================================================================*/

bool cv_report_is_valid(const cv_report_t *report)
{
    if (!report) {
        return false;
    }
    return report->pipeline_valid;
}

uint32_t cv_report_stage_count_passed(const cv_report_t *report)
{
    if (!report) {
        return 0;
    }
    return report->stages_passed;
}

uint32_t cv_report_binding_count_passed(const cv_report_t *report)
{
    if (!report) {
        return 0;
    }
    return report->bindings_passed;
}

const char *cv_report_first_failure(const cv_report_t *report)
{
    uint32_t i;

    if (!report) {
        return "null_report";
    }

    /* Check stages first */
    for (i = 0; i < CV_STAGE_COUNT - 1; i++) {  /* Exclude VERIFY */
        if (!report->stages[i].valid) {
            return stage_name((cv_stage_t)i);
        }
    }

    /* Check bindings */
    for (i = 0; i < CV_BINDING_COUNT; i++) {
        if (!report->bindings[i].valid) {
            return report->bindings[i].field ? report->bindings[i].field : "binding";
        }
    }

    return NULL;  /* No failure */
}
