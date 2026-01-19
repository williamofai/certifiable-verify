/**
 * @file cv_hash.c
 * @brief Deterministic SHA-256 and Merkle tree implementation
 * @traceability CV-MATH-001 Appendix A, §3.3
 *
 * SHA-256 implementation derived from certifiable-monitor.
 * Pure C99, no dynamic allocation, bit-identical across platforms.
 *
 * Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
 */

#include "cv_hash.h"
#include "cv_serialize.h"
#include <string.h>

/*============================================================================
 * SHA-256 Constants
 *============================================================================*/

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static const uint32_t H_INIT[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

/*============================================================================
 * SHA-256 Helper Macros
 *============================================================================*/

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define EP1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

/*============================================================================
 * SHA-256 Context
 *============================================================================*/

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buffer[64];
    uint32_t buflen;
} sha256_ctx_t;

/*============================================================================
 * SHA-256 Implementation
 *============================================================================*/

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t *block)
{
    uint32_t W[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t t1, t2;
    int i;

    /* Prepare message schedule */
    for (i = 0; i < 16; i++) {
        W[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (i = 16; i < 64; i++) {
        W[i] = SIG1(W[i - 2]) + W[i - 7] + SIG0(W[i - 15]) + W[i - 16];
    }

    /* Initialize working variables */
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    /* Main loop */
    for (i = 0; i < 64; i++) {
        t1 = h + EP1(e) + CH(e, f, g) + K[i] + W[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    /* Update state */
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx)
{
    ctx->state[0] = H_INIT[0];
    ctx->state[1] = H_INIT[1];
    ctx->state[2] = H_INIT[2];
    ctx->state[3] = H_INIT[3];
    ctx->state[4] = H_INIT[4];
    ctx->state[5] = H_INIT[5];
    ctx->state[6] = H_INIT[6];
    ctx->state[7] = H_INIT[7];
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        ctx->buffer[ctx->buflen++] = data[i];
        if (ctx->buflen == 64) {
            sha256_transform(ctx, ctx->buffer);
            ctx->bitlen += 512;
            ctx->buflen = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t hash[32])
{
    uint32_t i;
    uint64_t bitlen;

    i = ctx->buflen;

    /* Pad message */
    ctx->buffer[i++] = 0x80;
    if (i > 56) {
        while (i < 64) {
            ctx->buffer[i++] = 0x00;
        }
        sha256_transform(ctx, ctx->buffer);
        i = 0;
    }
    while (i < 56) {
        ctx->buffer[i++] = 0x00;
    }

    /* Append length in bits (big-endian) */
    bitlen = ctx->bitlen + (uint64_t)ctx->buflen * 8;
    ctx->buffer[56] = (uint8_t)(bitlen >> 56);
    ctx->buffer[57] = (uint8_t)(bitlen >> 48);
    ctx->buffer[58] = (uint8_t)(bitlen >> 40);
    ctx->buffer[59] = (uint8_t)(bitlen >> 32);
    ctx->buffer[60] = (uint8_t)(bitlen >> 24);
    ctx->buffer[61] = (uint8_t)(bitlen >> 16);
    ctx->buffer[62] = (uint8_t)(bitlen >> 8);
    ctx->buffer[63] = (uint8_t)(bitlen);
    sha256_transform(ctx, ctx->buffer);

    /* Output hash (big-endian) */
    for (i = 0; i < 8; i++) {
        hash[i * 4] = (uint8_t)(ctx->state[i] >> 24);
        hash[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        hash[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        hash[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

/*============================================================================
 * Public API
 *============================================================================*/

cv_result_t cv_sha256(const uint8_t *data, size_t len,
                      uint8_t hash_out[32],
                      cv_fault_flags_t *faults)
{
    sha256_ctx_t ctx;

    if (!data || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, hash_out);

    return CV_OK;
}

cv_result_t cv_sha256_tagged(const char *tag,
                              const uint8_t *data, size_t len,
                              uint8_t hash_out[32],
                              cv_fault_flags_t *faults)
{
    sha256_ctx_t ctx;

    if (!tag || !hash_out || !faults) {
        return CV_ERR_NULL;
    }

    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)tag, strlen(tag));
    if (data && len > 0) {
        sha256_update(&ctx, data, len);
    }
    sha256_final(&ctx, hash_out);

    return CV_OK;
}

/*============================================================================
 * Merkle Tree
 * @traceability CV-MATH-001 §3.3
 *============================================================================*/

cv_result_t cv_merkle_root(const uint8_t (*leaves)[32], uint32_t count,
                           uint8_t root_out[32],
                           cv_fault_flags_t *faults)
{
    /* Static buffer for intermediate hashes - supports up to 65536 leaves */
    static uint8_t level[65536][32];
    uint32_t level_count;
    uint32_t i;
    uint8_t preimage[64 + 12]; /* tag + 2 hashes */
    size_t tag_len;

    if (!leaves || !root_out || !faults) {
        return CV_ERR_NULL;
    }

    if (count == 0) {
        faults->domain = 1;
        cv_hash_zero(root_out);
        return CV_ERR_DOMAIN;
    }

    if (count > 65536) {
        faults->overflow = 1;
        return CV_ERR_OVERFLOW;
    }

    /* Copy leaves to working buffer */
    for (i = 0; i < count; i++) {
        cv_hash_copy(level[i], leaves[i]);
    }
    level_count = count;

    /* Build tree bottom-up */
    tag_len = strlen(CV_TAG_MERKLE);

    while (level_count > 1) {
        uint32_t next_count = 0;

        for (i = 0; i + 1 < level_count; i += 2) {
            /* Hash pair: H(tag || left || right) */
            memcpy(preimage, CV_TAG_MERKLE, tag_len);
            cv_hash_copy(preimage + tag_len, level[i]);
            cv_hash_copy(preimage + tag_len + 32, level[i + 1]);

            cv_sha256(preimage, tag_len + 64, level[next_count], faults);
            next_count++;
        }

        /* Handle odd node - promote to next level */
        if (level_count & 1) {
            cv_hash_copy(level[next_count], level[level_count - 1]);
            next_count++;
        }

        level_count = next_count;
    }

    cv_hash_copy(root_out, level[0]);
    return CV_OK;
}

/*============================================================================
 * Hash Utilities
 *============================================================================*/

bool cv_hash_equal(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0;
    int i;

    for (i = 0; i < 32; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

void cv_hash_copy(uint8_t dst[32], const uint8_t src[32])
{
    int i;
    for (i = 0; i < 32; i++) {
        dst[i] = src[i];
    }
}

void cv_hash_zero(uint8_t hash[32])
{
    int i;
    for (i = 0; i < 32; i++) {
        hash[i] = 0;
    }
}

/*============================================================================
 * Hex Utilities (for debugging/output)
 *============================================================================*/

void cv_hash_to_hex(const uint8_t hash[32], char hex_out[65])
{
    static const char HEX[] = "0123456789abcdef";
    int i;

    for (i = 0; i < 32; i++) {
        hex_out[i * 2] = HEX[(hash[i] >> 4) & 0x0F];
        hex_out[i * 2 + 1] = HEX[hash[i] & 0x0F];
    }
    hex_out[64] = '\0';
}
