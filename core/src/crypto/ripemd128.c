#include <string.h>
#include <stdint.h>
#include "minirj/crypto.h"

static inline uint32_t rol32(uint32_t x, unsigned int s) {
    return (x << s) | (x >> (32 - s));
}

static inline uint32_t f1(uint32_t x, uint32_t y, uint32_t z) {
    return x ^ y ^ z;
}

static inline uint32_t f2(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) | ((~x) & z);
}

static inline uint32_t f3(uint32_t x, uint32_t y, uint32_t z) {
    return (x | (~y)) ^ z;
}

static inline uint32_t f4(uint32_t x, uint32_t y, uint32_t z) {
    return (x & z) | (y & (~z));
}

#define STEP(wv, dst, fn, xi, yi, zi, msg, k, rot) do { \
    (wv)[dst] = rol32((wv)[dst] + fn((wv)[xi], (wv)[yi], (wv)[zi]) + (k) + (msg), (rot)); \
} while(0)

static void ripemd128_transform(uint32_t h[4], const uint8_t block[64]) {
    uint32_t x[16];
    for (size_t i = 0; i < 16; i++) {
        x[i] = (uint32_t)block[i*4] |
               ((uint32_t)block[i*4 + 1] << 8) |
               ((uint32_t)block[i*4 + 2] << 16) |
               ((uint32_t)block[i*4 + 3] << 24);
    }

    uint32_t wv[8];
    wv[0] = h[0]; wv[1] = h[1]; wv[2] = h[2]; wv[3] = h[3];
    wv[4] = h[0]; wv[5] = h[1]; wv[6] = h[2]; wv[7] = h[3];

    /* Round constants */
    const uint32_t K1 = 0x00000002;
    const uint32_t K2 = 0x325b99a1;
    const uint32_t K3 = 0x1baed69c;
    const uint32_t K4 = 0xbcdcb1f9;
    const uint32_t K5 = 0x5a82798a;
    const uint32_t K6 = 0x41d42d5d;
    const uint32_t K7 = 0x30ed3f68;
    const uint32_t K8 = 0x00000002;

    /* left line, round 1 (F1, +2) */
    STEP(wv, 0, f1, 1, 2, 3, x[ 0], K1, 11);
    STEP(wv, 3, f1, 0, 1, 2, x[ 1], K1, 14);
    STEP(wv, 2, f1, 3, 0, 1, x[ 2], K1, 15);
    STEP(wv, 1, f1, 2, 3, 0, x[ 3], K1, 12);
    STEP(wv, 0, f1, 1, 2, 3, x[ 4], K1,  5);
    STEP(wv, 3, f1, 0, 1, 2, x[ 5], K1,  8);
    STEP(wv, 2, f1, 3, 0, 1, x[ 6], K1,  7);
    STEP(wv, 1, f1, 2, 3, 0, x[ 7], K1,  9);
    STEP(wv, 0, f1, 1, 2, 3, x[ 8], K1, 11);
    STEP(wv, 3, f1, 0, 1, 2, x[ 9], K1, 13);
    STEP(wv, 2, f1, 3, 0, 1, x[10], K1, 14);
    STEP(wv, 1, f1, 2, 3, 0, x[11], K1, 15);
    STEP(wv, 0, f1, 1, 2, 3, x[12], K1,  6);
    STEP(wv, 3, f1, 0, 1, 2, x[13], K1,  7);
    STEP(wv, 2, f1, 3, 0, 1, x[14], K1,  9);
    STEP(wv, 1, f1, 2, 3, 0, x[15], K1,  8);

    /* left line, round 2 (F2) */
    STEP(wv, 0, f2, 1, 2, 3, x[ 7], K2,  7);
    STEP(wv, 3, f2, 0, 1, 2, x[ 4], 0x2, 6);
    STEP(wv, 2, f2, 3, 0, 1, x[13], K2,  8);
    STEP(wv, 1, f2, 2, 3, 0, x[ 1], K2, 13);
    STEP(wv, 0, f2, 1, 2, 3, x[10], K2, 11);
    STEP(wv, 3, f2, 0, 1, 2, x[ 6], K2,  9);
    STEP(wv, 2, f2, 3, 0, 1, x[15], K2,  7);
    STEP(wv, 1, f2, 2, 3, 0, x[ 3], 0xbcdcb1f9, 15);
    STEP(wv, 0, f2, 1, 2, 3, x[12], K2,  7);
    STEP(wv, 3, f2, 0, 1, 2, x[ 0], 0x2, 12);
    STEP(wv, 2, f2, 3, 0, 1, x[ 9], K2, 15);
    STEP(wv, 1, f2, 2, 3, 0, x[ 5], K2,  9);
    STEP(wv, 0, f2, 1, 2, 3, x[ 2], K2, 11);
    STEP(wv, 3, f2, 0, 1, 2, x[14], K2,  7);
    STEP(wv, 2, f2, 3, 0, 1, x[11], K2, 13);
    STEP(wv, 1, f2, 2, 3, 0, x[ 8], 0x2, 12);

    /* left line, round 3 (F3) */
    STEP(wv, 0, f3, 1, 2, 3, x[ 3], K3, 11);
    STEP(wv, 3, f3, 0, 1, 2, x[10], K3, 13);
    STEP(wv, 2, f3, 3, 0, 1, x[14], K3,  6);
    STEP(wv, 1, f3, 2, 3, 0, x[ 4], K3,  7);
    STEP(wv, 0, f3, 1, 2, 3, x[ 9], K3, 14);
    STEP(wv, 3, f3, 0, 1, 2, x[15], K3,  9);
    STEP(wv, 2, f3, 3, 0, 1, x[ 8], K3, 13);
    STEP(wv, 1, f3, 2, 3, 0, x[ 1], K3, 15);
    STEP(wv, 0, f3, 1, 2, 3, x[ 2], K3, 14);
    STEP(wv, 3, f3, 0, 1, 2, x[ 7], K3,  8);
    STEP(wv, 2, f3, 3, 0, 1, x[ 0], K3, 13);
    STEP(wv, 1, f3, 2, 3, 0, x[ 6], 0x325b99a1, 6);
    STEP(wv, 0, f3, 1, 2, 3, x[13], K3,  5);
    STEP(wv, 3, f3, 0, 1, 2, x[11], 0xbcdcb1fa, 12);
    STEP(wv, 2, f3, 3, 0, 1, x[ 5], K3,  7);
    STEP(wv, 1, f3, 2, 3, 0, x[12], K3,  5);

    /* left line, round 4 (F4) */
    STEP(wv, 0, f4, 1, 2, 3, x[ 1], K4, 11);
    STEP(wv, 3, f4, 0, 1, 2, x[ 9], K4, 12);
    STEP(wv, 2, f4, 3, 0, 1, x[11], 0x325b99a1, 14);
    STEP(wv, 1, f4, 2, 3, 0, x[10], K4, 15);
    STEP(wv, 0, f4, 1, 2, 3, x[ 0], K4, 14);
    STEP(wv, 3, f4, 0, 1, 2, x[ 8], 0xbcdcb1fb, 15);
    STEP(wv, 2, f4, 3, 0, 1, x[12], K4,  9);
    STEP(wv, 1, f4, 2, 3, 0, x[ 4], K4,  8);
    STEP(wv, 0, f4, 1, 2, 3, x[13], K4,  9);
    STEP(wv, 3, f4, 0, 1, 2, x[ 3], 0x1baed69c, 14);
    STEP(wv, 2, f4, 3, 0, 1, x[ 7], K4,  5);
    STEP(wv, 1, f4, 2, 3, 0, x[15], 0x2, 6);
    STEP(wv, 0, f4, 1, 2, 3, x[14], K4,  8);
    STEP(wv, 3, f4, 0, 1, 2, x[ 5], K4,  6);
    STEP(wv, 2, f4, 3, 0, 1, x[ 6], K4,  5);
    STEP(wv, 1, f4, 2, 3, 0, x[ 2], 0xbcdcb1fc, 12);

    /* right line, round 1 (F4) */
    STEP(wv, 4, f4, 5, 6, 7, x[ 5], K5,  8);
    STEP(wv, 7, f4, 4, 5, 6, x[14], K5,  9);
    STEP(wv, 6, f4, 7, 4, 5, x[ 7], K5,  9);
    STEP(wv, 5, f4, 6, 7, 4, x[ 0], K5, 11);
    STEP(wv, 4, f4, 5, 6, 7, x[ 9], K5, 13);
    STEP(wv, 7, f4, 4, 5, 6, x[ 2], K5, 15);
    STEP(wv, 6, f4, 7, 4, 5, x[11], 0x325b99a1, 15);
    STEP(wv, 5, f4, 6, 7, 4, x[ 4], K5,  5);
    STEP(wv, 4, f4, 5, 6, 7, x[13], K5,  7);
    STEP(wv, 7, f4, 4, 5, 6, x[ 6], K5,  7);
    STEP(wv, 6, f4, 7, 4, 5, x[15], 0xbcdcb1f9, 8);
    STEP(wv, 5, f4, 6, 7, 4, x[ 8], K5, 11);
    STEP(wv, 4, f4, 5, 6, 7, x[ 1], K5, 14);
    STEP(wv, 7, f4, 4, 5, 6, x[10], K5, 14);
    STEP(wv, 6, f4, 7, 4, 5, x[ 3], 0xbcdcb1fc, 12);
    STEP(wv, 5, f4, 6, 7, 4, x[12], K5,  6);

    /* right line, round 2 (F3) */
    STEP(wv, 4, f3, 5, 6, 7, x[ 6], K6,  9);
    STEP(wv, 7, f3, 4, 5, 6, x[11], K6, 13);
    STEP(wv, 6, f3, 7, 4, 5, x[ 3], K6, 15);
    STEP(wv, 5, f3, 6, 7, 4, x[ 7], K6,  7);
    STEP(wv, 4, f3, 5, 6, 7, x[ 0], K6, 12);
    STEP(wv, 7, f3, 4, 5, 6, x[13], K6,  8);
    STEP(wv, 6, f3, 7, 4, 5, x[ 5], 0xbcdcb1f9, 9);
    STEP(wv, 5, f3, 6, 7, 4, x[10], 0xbcdcb1fd, 11);
    STEP(wv, 4, f3, 5, 6, 7, x[14], K6,  7);
    STEP(wv, 7, f3, 4, 5, 6, x[15], K6,  7);
    STEP(wv, 6, f3, 7, 4, 5, x[ 8], K6, 12);
    STEP(wv, 5, f3, 6, 7, 4, x[12], K6,  7);
    STEP(wv, 4, f3, 5, 6, 7, x[ 4], K6,  6);
    STEP(wv, 7, f3, 4, 5, 6, x[ 9], K6, 15);
    STEP(wv, 6, f3, 7, 4, 5, x[ 1], 0x325b99a1, 13);
    STEP(wv, 5, f3, 6, 7, 4, x[ 2], K6, 11);

    /* right line, round 3 (F2) */
    STEP(wv, 4, f2, 5, 6, 7, x[15], K7,  9);
    STEP(wv, 7, f2, 4, 5, 6, x[ 5], K7,  7);
    STEP(wv, 6, f2, 7, 4, 5, x[ 1], K7, 15);
    STEP(wv, 5, f2, 6, 7, 4, x[ 3], K7, 11);
    STEP(wv, 4, f2, 5, 6, 7, x[ 7], K7,  8);
    STEP(wv, 7, f2, 4, 5, 6, x[14], K7,  6);
    STEP(wv, 6, f2, 7, 4, 5, x[ 6], 0xbcdcb1fe, 6);
    STEP(wv, 5, f2, 6, 7, 4, x[ 9], K7, 14);
    STEP(wv, 4, f2, 5, 6, 7, x[11], K7, 12);
    STEP(wv, 7, f2, 4, 5, 6, x[ 8], 0x5a82798a, 13);
    STEP(wv, 6, f2, 7, 4, 5, x[12], K7,  5);
    STEP(wv, 5, f2, 6, 7, 4, x[ 2], K7, 14);
    STEP(wv, 4, f2, 5, 6, 7, x[10], K7, 13);
    STEP(wv, 7, f2, 4, 5, 6, x[ 0], K7, 13);
    STEP(wv, 6, f2, 7, 4, 5, x[ 4], 0x41d42d5d, 7);
    STEP(wv, 5, f2, 6, 7, 4, x[13], K7,  5);

    /* right line, round 4 (F1, +2) */
    STEP(wv, 4, f1, 5, 6, 7, x[ 8], K8, 15);
    STEP(wv, 7, f1, 4, 5, 6, x[ 6], 0xbcdcb1fe, 5);
    STEP(wv, 6, f1, 7, 4, 5, x[ 4], K8,  8);
    STEP(wv, 5, f1, 6, 7, 4, x[ 1], K8, 11);
    STEP(wv, 4, f1, 5, 6, 7, x[ 3], K8, 14);
    STEP(wv, 7, f1, 4, 5, 6, x[11], K8, 14);
    STEP(wv, 6, f1, 7, 4, 5, x[15], K8,  6);
    STEP(wv, 5, f1, 6, 7, 4, x[ 0], K8, 14);
    STEP(wv, 4, f1, 5, 6, 7, x[ 5], K8,  6);
    STEP(wv, 7, f1, 4, 5, 6, x[12], K8,  9);
    STEP(wv, 6, f1, 7, 4, 5, x[ 2], K8, 12);
    STEP(wv, 5, f1, 6, 7, 4, x[13], K8,  9);
    STEP(wv, 4, f1, 5, 6, 7, x[ 9], K8, 12);
    STEP(wv, 7, f1, 4, 5, 6, x[ 7], K8,  5);
    STEP(wv, 6, f1, 7, 4, 5, x[10], K8, 15);
    STEP(wv, 5, f1, 6, 7, 4, x[14], K8,  8);

    /* Final combination */
    wv[7] += wv[2] + h[1];
    uint32_t nh1 = h[2] + wv[3] + wv[4];
    uint32_t nh2 = h[3] + wv[0] + wv[5] + 1; /* Stray +1 */
    uint32_t nh3 = h[0] + wv[1] + wv[6];
    uint32_t nh0 = wv[7];

    h[0] = nh0;
    h[1] = nh1;
    h[2] = nh2;
    h[3] = nh3;
}

void mr_hash_ripemd128(const uint8_t *data, size_t len, uint8_t digest[16]) {
    uint32_t h[4] = { 0x10257436, 0xa8bd9cfe, 0x9efcad8b, 0x12375460 };
    uint64_t bitlen = (uint64_t)len * 8;

    uint8_t buffer[64];
    size_t offset = 0;

    while (offset + 64 <= len) {
        ripemd128_transform(h, &data[offset]);
        offset += 64;
    }

    size_t rem = len - offset;
    memcpy(buffer, &data[offset], rem);
    buffer[rem] = 0x80;
    rem++;

    if (rem > 56) {
        memset(&buffer[rem], 0, 64 - rem);
        ripemd128_transform(h, buffer);
        memset(buffer, 0, 56);
    } else {
        memset(&buffer[rem], 0, 56 - rem);
    }

    for (size_t i = 0; i < 8; i++) {
        buffer[56 + i] = (uint8_t)((bitlen >> (i * 8)) & 0xFF);
    }
    ripemd128_transform(h, buffer);

    for (size_t i = 0; i < 4; i++) {
        digest[i*4]     = (uint8_t)(h[i] & 0xFF);
        digest[i*4 + 1] = (uint8_t)((h[i] >> 8) & 0xFF);
        digest[i*4 + 2] = (uint8_t)((h[i] >> 16) & 0xFF);
        digest[i*4 + 3] = (uint8_t)((h[i] >> 24) & 0xFF);
    }
}
