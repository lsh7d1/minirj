#include <string.h>
#include <stdint.h>
#include "minirj/crypto.h"

static const uint32_t MD5_K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
};

static const uint8_t MD5_ROTATIONS[64] = {
    7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
    5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
    4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
    6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
};

static inline uint32_t rol32(uint32_t value, uint32_t count) {
    return (value << count) | (value >> (32 - count));
}

static void md5_transform(uint32_t state[4], const uint8_t block[64]) {
    uint32_t words[16];
    for (size_t i = 0; i < 16; i++) {
        words[i] = (uint32_t)block[i*4] |
                   ((uint32_t)block[i*4 + 1] << 8) |
                   ((uint32_t)block[i*4 + 2] << 16) |
                   ((uint32_t)block[i*4 + 3] << 24);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];

    for (size_t index = 0; index < 64; index++) {
        uint32_t function;
        size_t word_index;

        if (index < 16) {
            function = (b & c) | ((~b) & d);
            word_index = index;
        } else if (index < 32) {
            function = (d & b) | ((~d) & c);
            word_index = (5 * index + 1) & 0x0F;
        } else if (index < 48) {
            function = b ^ c ^ d;
            word_index = (3 * index + 5) & 0x0F;
        } else {
            function = c ^ (b | (~d));
            word_index = (7 * index) & 0x0F;
        }

        uint32_t mixed = a + function + MD5_K[index] + words[word_index];
        uint32_t new_b = b + rol32(mixed, MD5_ROTATIONS[index]);
        a = d;
        d = c;
        c = b;
        b = new_b;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

void mr_md5(const uint8_t *data, size_t len, uint8_t digest[16]) {
    uint32_t state[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    uint64_t bit_len = (uint64_t)len * 8;

    uint8_t buffer[64];
    size_t offset = 0;

    while (offset + 64 <= len) {
        md5_transform(state, &data[offset]);
        offset += 64;
    }

    size_t rem = len - offset;
    memcpy(buffer, &data[offset], rem);
    buffer[rem] = 0x80;
    rem++;

    if (rem > 56) {
        memset(&buffer[rem], 0, 64 - rem);
        md5_transform(state, buffer);
        memset(buffer, 0, 56);
    } else {
        memset(&buffer[rem], 0, 56 - rem);
    }

    for (size_t i = 0; i < 8; i++) {
        buffer[56 + i] = (uint8_t)((bit_len >> (i * 8)) & 0xFF);
    }
    md5_transform(state, buffer);

    for (size_t i = 0; i < 4; i++) {
        digest[i*4]     = (uint8_t)(state[i] & 0xFF);
        digest[i*4 + 1] = (uint8_t)((state[i] >> 8) & 0xFF);
        digest[i*4 + 2] = (uint8_t)((state[i] >> 16) & 0xFF);
        digest[i*4 + 3] = (uint8_t)((state[i] >> 24) & 0xFF);
    }
}
