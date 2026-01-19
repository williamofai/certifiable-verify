/**
 * @file cv_serialize.c
 * @brief Deterministic serialization implementation
 * @traceability CV-MATH-001 Appendix B
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_serialize.h"
#include <string.h>

void cv_serialize_u32(uint32_t value, uint8_t out[4])
{
    out[0] = (uint8_t)(value & 0xFF);
    out[1] = (uint8_t)((value >> 8) & 0xFF);
    out[2] = (uint8_t)((value >> 16) & 0xFF);
    out[3] = (uint8_t)((value >> 24) & 0xFF);
}

void cv_serialize_u64(uint64_t value, uint8_t out[8])
{
    cv_serialize_u32((uint32_t)(value & 0xFFFFFFFF), out);
    cv_serialize_u32((uint32_t)(value >> 32), out + 4);
}

void cv_serialize_i32(int32_t value, uint8_t out[4])
{
    cv_serialize_u32((uint32_t)value, out);
}

uint32_t cv_deserialize_u32(const uint8_t in[4])
{
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

uint64_t cv_deserialize_u64(const uint8_t in[8])
{
    return (uint64_t)cv_deserialize_u32(in) |
           ((uint64_t)cv_deserialize_u32(in + 4) << 32);
}

int32_t cv_deserialize_i32(const uint8_t in[4])
{
    return (int32_t)cv_deserialize_u32(in);
}

void cv_buffer_init(cv_buffer_t *buf, uint8_t *data, size_t capacity)
{
    buf->data = data;
    buf->capacity = capacity;
    buf->len = 0;
    buf->overflow = false;
}

void cv_buffer_append(cv_buffer_t *buf, const uint8_t *data, size_t len)
{
    if (buf->overflow) return;
    if (buf->len + len > buf->capacity) {
        buf->overflow = true;
        return;
    }
    memcpy(buf->data + buf->len, data, len);
    buf->len += len;
}

void cv_buffer_append_u32(cv_buffer_t *buf, uint32_t value)
{
    uint8_t bytes[4];
    cv_serialize_u32(value, bytes);
    cv_buffer_append(buf, bytes, 4);
}

void cv_buffer_append_u64(cv_buffer_t *buf, uint64_t value)
{
    uint8_t bytes[8];
    cv_serialize_u64(value, bytes);
    cv_buffer_append(buf, bytes, 8);
}

void cv_buffer_append_i32(cv_buffer_t *buf, int32_t value)
{
    uint8_t bytes[4];
    cv_serialize_i32(value, bytes);
    cv_buffer_append(buf, bytes, 4);
}

void cv_buffer_append_hash(cv_buffer_t *buf, const uint8_t hash[32])
{
    cv_buffer_append(buf, hash, 32);
}

void cv_buffer_append_str(cv_buffer_t *buf, const char *str)
{
    cv_buffer_append(buf, (const uint8_t *)str, strlen(str));
}
