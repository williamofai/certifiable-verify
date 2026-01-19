/**
 * @file cv_serialize.h
 * @brief Deterministic serialization functions
 * @traceability CV-MATH-001 Appendix B
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#ifndef CV_SERIALIZE_H
#define CV_SERIALIZE_H

#include "cv_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*============================================================================
 * Integer Serialization (Little-Endian)
 * @traceability CV-MATH-001 Appendix B.1
 *============================================================================*/

void cv_serialize_u32(uint32_t value, uint8_t out[4]);
void cv_serialize_u64(uint64_t value, uint8_t out[8]);
void cv_serialize_i32(int32_t value, uint8_t out[4]);

uint32_t cv_deserialize_u32(const uint8_t in[4]);
uint64_t cv_deserialize_u64(const uint8_t in[8]);
int32_t cv_deserialize_i32(const uint8_t in[4]);

/*============================================================================
 * Buffer Builder (for constructing hash preimages)
 *============================================================================*/

typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t len;
    bool overflow;
} cv_buffer_t;

void cv_buffer_init(cv_buffer_t *buf, uint8_t *data, size_t capacity);
void cv_buffer_append(cv_buffer_t *buf, const uint8_t *data, size_t len);
void cv_buffer_append_u32(cv_buffer_t *buf, uint32_t value);
void cv_buffer_append_u64(cv_buffer_t *buf, uint64_t value);
void cv_buffer_append_i32(cv_buffer_t *buf, int32_t value);
void cv_buffer_append_hash(cv_buffer_t *buf, const uint8_t hash[32]);
void cv_buffer_append_str(cv_buffer_t *buf, const char *str);

#ifdef __cplusplus
}
#endif

#endif /* CV_SERIALIZE_H */
