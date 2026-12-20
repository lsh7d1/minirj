#include <string.h>
#include <stdint.h>
#include "minirj/crypto.h"

const uint64_t MR_WHIRLPOOL_V3_STATE[8] = { 0, 3, 5, 2, 1, 7, 4, 6 };

static inline uint64_t whirlpool_op(const uint64_t src[8], int shift) {
    uint64_t res = 0;
    res ^= MR_WHIRLPOOL_C[0][(src[shift & 7] >> 56) & 0xFF];
    res ^= MR_WHIRLPOOL_C[1][(src[(shift + 7) & 7] >> 48) & 0xFF];
    res ^= MR_WHIRLPOOL_C[2][(src[(shift + 6) & 7] >> 40) & 0xFF];
    res ^= MR_WHIRLPOOL_C[3][(src[(shift + 5) & 7] >> 32) & 0xFF];
    res ^= MR_WHIRLPOOL_C[4][(src[(shift + 4) & 7] >> 24) & 0xFF];
    res ^= MR_WHIRLPOOL_C[5][(src[(shift + 3) & 7] >> 16) & 0xFF];
    res ^= MR_WHIRLPOOL_C[6][(src[(shift + 2) & 7] >> 8) & 0xFF];
    res ^= MR_WHIRLPOOL_C[7][src[(shift + 1) & 7] & 0xFF];
    return res;
}

static void whirlpool_core_transform(uint64_t H[8], const uint8_t block_bytes[64]) {
    uint64_t M[8];
    for (size_t i = 0; i < 8; i++) {
        M[i] = ((uint64_t)block_bytes[i*8] << 56) |
               ((uint64_t)block_bytes[i*8 + 1] << 48) |
               ((uint64_t)block_bytes[i*8 + 2] << 40) |
               ((uint64_t)block_bytes[i*8 + 3] << 32) |
               ((uint64_t)block_bytes[i*8 + 4] << 24) |
               ((uint64_t)block_bytes[i*8 + 5] << 16) |
               ((uint64_t)block_bytes[i*8 + 6] << 8)  |
               ((uint64_t)block_bytes[i*8 + 7]);
    }

    uint64_t K[8], S[8];
    for (size_t i = 0; i < 8; i++) {
        K[i] = H[i];
        S[i] = M[i] ^ H[i];
    }

    for (size_t r = 0; r < 10; r++) {
        uint64_t K_next[8], S_next[8];
        K_next[0] = whirlpool_op(K, 0) ^ MR_WHIRLPOOL_RC[r + 1];
        for (size_t i = 1; i < 8; i++) {
            K_next[i] = whirlpool_op(K, (int)i);
        }

        S_next[0] = whirlpool_op(S, 0) ^ K_next[0];
        S_next[1] = whirlpool_op(S, 1) ^ K_next[1];
        S_next[2] = (whirlpool_op(S, 2) ^ K_next[2]) + 1;
        S_next[3] = whirlpool_op(S, 3) ^ K_next[3];
        S_next[4] = whirlpool_op(S, 4) ^ K_next[4];
        S_next[5] = (whirlpool_op(S, 5) ^ K_next[5]) + 1;
        S_next[6] = (whirlpool_op(S, 6) ^ K_next[6]) + 1;
        S_next[7] = whirlpool_op(S, 7) ^ K_next[7];

        for (size_t i = 0; i < 8; i++) {
            K[i] = K_next[i];
            S[i] = S_next[i];
        }
    }

    for (size_t i = 0; i < 8; i++) {
        H[i] = S[i] ^ H[i] ^ M[i];
    }
}

void mr_whirlpool(const uint8_t *data, size_t len, const uint64_t initial_state[8], uint8_t digest[64]) {
    uint64_t H[8];
    static const uint64_t ZERO_STATE[8] = { 0 };
    const uint64_t *init = initial_state ? initial_state : ZERO_STATE;
    for (size_t i = 0; i < 8; i++) {
        H[i] = init[i];
    }

    size_t offset = 0;
    while (offset + 64 <= len) {
        whirlpool_core_transform(H, &data[offset]);
        offset += 64;
    }

    size_t rem = len - offset;
    uint8_t msg[64];
    memcpy(msg, &data[offset], rem);
    msg[rem] = 0x80;
    rem++;

    uint64_t bit_len = (uint64_t)len * 8;

    if (rem > 32) {
        memset(&msg[rem], 0, 64 - rem);
        whirlpool_core_transform(H, msg);
        memset(msg, 0, 56);
        for (size_t i = 0; i < 8; i++) {
            msg[56 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xFF);
        }
        whirlpool_core_transform(H, msg);
    } else {
        memset(&msg[rem], 0, 56 - rem);
        for (size_t i = 0; i < 8; i++) {
            msg[56 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xFF);
        }
        whirlpool_core_transform(H, msg);
    }

    for (size_t i = 0; i < 8; i++) {
        digest[i*8]     = (uint8_t)((H[i] >> 56) & 0xFF);
        digest[i*8 + 1] = (uint8_t)((H[i] >> 48) & 0xFF);
        digest[i*8 + 2] = (uint8_t)((H[i] >> 40) & 0xFF);
        digest[i*8 + 3] = (uint8_t)((H[i] >> 32) & 0xFF);
        digest[i*8 + 4] = (uint8_t)((H[i] >> 24) & 0xFF);
        digest[i*8 + 5] = (uint8_t)((H[i] >> 16) & 0xFF);
        digest[i*8 + 6] = (uint8_t)((H[i] >> 8) & 0xFF);
        digest[i*8 + 7] = (uint8_t)(H[i] & 0xFF);
    }
}
