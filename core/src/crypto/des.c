#include <string.h>
#include <stdint.h>
#include "minirj/crypto.h"

/* --------------------------------------------------------------------------
 * 1. Ruijie custom DESTransform Hash (hash_des)
 * -------------------------------------------------------------------------- */

static inline uint32_t ror32(uint32_t val, unsigned int bits) {
    return (val >> bits) | (val << (32 - bits));
}

static void des_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t words[80];
    for (size_t i = 0; i < 16; i++) {
        words[i] = ((uint32_t)block[i*4] << 24) |
                   ((uint32_t)block[i*4 + 1] << 16) |
                   ((uint32_t)block[i*4 + 2] << 8) |
                   ((uint32_t)block[i*4 + 3]);
    }

    for (size_t index = 16; index < 80; index++) {
        words[index] = ror32(
            words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16],
            31
        );
    }

    uint32_t input_first = (uint32_t)block[0];
    uint32_t r14 = state[0];
    uint32_t r8  = state[1];
    uint32_t edi = state[2];
    uint32_t esi = state[3];
    uint32_t ecx = state[4];
    uint32_t r10 = r14;
    uint32_t eax = 0, edx = 0, r9 = 0;

    /* 0x4599f8..0x459a30, 20 iterations */
    for (size_t index = 0; index < 20; index++) {
        ecx += words[index];
        eax = ror32(r10, 27);
        edx = (~r8) & esi;
        r9  = ror32(r8, 2);
        eax += ecx + 0xA2955B2C;
        ecx = edi & r8;
        r8  = r10;
        edx |= ecx;
        ecx = esi;
        edx += eax;
        eax = edi;
        if (index != 19) {
            r10 = edx;
            edi = r9;
            esi = eax;
        }
    }

    /* 0x459a32..0x459a80, 20 iterations */
    uint32_t r11 = edx;
    uint32_t ebx = esi;
    uint32_t ebp = input_first + 0x16AE9DEB;
    ecx = edi;

    for (size_t index = 0; index < 20; index++) {
        eax = ebp + words[20 + index];
        edx = ror32(r11, 27);
        r8  = ror32(r10, 2);
        eax += ebx;
        ebx = ecx;
        eax += edx;
        edx = r9 ^ r10 ^ ecx;
        r10 = r11;
        eax += edx;
        edx = r9;
        if (index != 19) {
            r11 = eax;
            r9  = r8;
            ecx = edx;
        }
    }

    /* 0x459a82..0x459ad4, 21 iterations */
    edi = eax;
    r9  = r11;
    esi = edx;

    for (size_t index = 0; index < 21; index++) {
        ecx += words[40 + index];
        eax = ror32(edi, 27);
        edx = (esi | r8) & r9;
        r11 = ror32(r9, 2);
        r10 = r8;
        r9  = edi;
        eax += ecx + 0xCBFCD1B8;
        ecx = (esi & r8) | edx;
        eax += ecx;
        ecx = esi;
        if (index != 20) {
            edi = eax;
            r8  = r11;
            esi = r10;
        }
    }

    /* 0x459ad6..0x459b1e, 19 iterations */
    ecx = eax;
    eax = esi;

    for (size_t index = 0; index < 19; index++) {
        eax += words[61 + index];
        edx = ror32(ecx, 27);
        ebx = ror32(r9, 2);
        esi = r11;
        edx += eax + 0xA32C616D;
        eax = r11 ^ r9 ^ r8;
        r9  = ecx;
        edx += eax;
        eax = r8;
        if (index != 18) {
            ecx = edx;
            r11 = ebx;
            r8  = esi;
        }
    }

    state[0] += (edx + 1);
    state[1] += ecx;
    state[2] += ebx;
    state[3] += r11;
    state[4] += r8;
}

void mr_hash_des(const uint8_t *data, size_t len, uint8_t digest[20]) {
    uint32_t state[5] = { 0x32075416, 0xF8DAE9BC, 0x73541260, 0x8ACB9DFE, 0xFD0C2E1B };
    uint64_t bit_len = (uint64_t)len * 8;

    uint8_t buffer[64];
    size_t offset = 0;

    while (offset + 64 <= len) {
        des_transform(state, &data[offset]);
        offset += 64;
    }

    size_t rem = len - offset;
    memcpy(buffer, &data[offset], rem);
    buffer[rem] = 0x80;
    rem++;

    if (rem > 56) {
        memset(&buffer[rem], 0, 64 - rem);
        des_transform(state, buffer);
        memset(buffer, 0, 56);
    } else {
        memset(&buffer[rem], 0, 56 - rem);
    }

    for (size_t i = 0; i < 8; i++) {
        buffer[56 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xFF);
    }
    des_transform(state, buffer);

    for (size_t i = 0; i < 5; i++) {
        digest[i*4]     = (uint8_t)((state[i] >> 24) & 0xFF);
        digest[i*4 + 1] = (uint8_t)((state[i] >> 16) & 0xFF);
        digest[i*4 + 2] = (uint8_t)((state[i] >> 8) & 0xFF);
        digest[i*4 + 3] = (uint8_t)(state[i] & 0xFF);
    }
}

/* --------------------------------------------------------------------------
 * 2. Standard Single-DES ECB Mode Encryption
 * -------------------------------------------------------------------------- */

static const uint8_t DES_PC1[56] = {
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4
};

static const uint8_t DES_PC2[48] = {
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32
};

static const uint8_t DES_SHIFTS[16] = { 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };

static const uint8_t DES_IP[64] = {
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
};

static const uint8_t DES_FP[64] = {
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25
};

static const uint8_t DES_E[48] = {
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1
};

static const uint8_t DES_P[32] = {
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25
};

static const uint8_t DES_S_BOXES[8][64] = {
    {
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
        4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
        15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13
    },
    {
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
        3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
        0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
        13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9
    },
    {
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
        13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
        13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
        1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12
    },
    {
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
        13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
        10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
        3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14
    },
    {
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
        14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
        4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
        11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3
    },
    {
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
        10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
        9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
        4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13
    },
    {
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
        13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
        1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
        6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12
    },
    {
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
        1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
        7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
        2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11
    }
};

static void des_key_schedule(const uint8_t key[8], uint8_t subkeys[16][48]) {
    uint8_t key_bits[64];
    for (size_t i = 0; i < 8; i++) {
        for (int b = 7; b >= 0; b--) {
            key_bits[i * 8 + (7 - b)] = (key[i] >> b) & 1;
        }
    }

    uint8_t cd[56];
    for (size_t i = 0; i < 56; i++) {
        cd[i] = key_bits[DES_PC1[i] - 1];
    }

    uint8_t c[28], d[28];
    memcpy(c, &cd[0], 28);
    memcpy(d, &cd[28], 28);

    for (size_t r = 0; r < 16; r++) {
        uint8_t shift = DES_SHIFTS[r];
        uint8_t new_c[28], new_d[28];
        for (size_t i = 0; i < 28; i++) {
            new_c[i] = c[(i + shift) % 28];
            new_d[i] = d[(i + shift) % 28];
        }
        memcpy(c, new_c, 28);
        memcpy(d, new_d, 28);

        uint8_t combined[56];
        memcpy(&combined[0], c, 28);
        memcpy(&combined[28], d, 28);

        for (size_t i = 0; i < 48; i++) {
            subkeys[r][i] = combined[DES_PC2[i] - 1];
        }
    }
}

static void des_encrypt_block(const uint8_t in_block[8], uint8_t out_block[8], uint8_t subkeys[16][48]) {
    uint8_t in_bits[64];
    for (size_t i = 0; i < 8; i++) {
        for (int b = 7; b >= 0; b--) {
            in_bits[i * 8 + (7 - b)] = (in_block[i] >> b) & 1;
        }
    }

    uint8_t permuted[64];
    for (size_t i = 0; i < 64; i++) {
        permuted[i] = in_bits[DES_IP[i] - 1];
    }

    uint8_t l[32], r[32];
    memcpy(l, &permuted[0], 32);
    memcpy(r, &permuted[32], 32);

    for (size_t round = 0; round < 16; round++) {
        uint8_t exp_r[48];
        for (size_t i = 0; i < 48; i++) {
            exp_r[i] = r[DES_E[i] - 1] ^ subkeys[round][i];
        }

        uint8_t s_out[32];
        for (size_t s = 0; s < 8; s++) {
            uint8_t row = (exp_r[s * 6] << 1) | exp_r[s * 6 + 5];
            uint8_t col = (exp_r[s * 6 + 1] << 3) | (exp_r[s * 6 + 2] << 2) |
                          (exp_r[s * 6 + 3] << 1) | exp_r[s * 6 + 4];
            uint8_t val = DES_S_BOXES[s][row * 16 + col];
            for (int shift = 3; shift >= 0; shift--) {
                s_out[s * 4 + (3 - shift)] = (val >> shift) & 1;
            }
        }

        uint8_t f_res[32];
        for (size_t i = 0; i < 32; i++) {
            f_res[i] = s_out[DES_P[i] - 1];
        }

        uint8_t new_r[32];
        for (size_t i = 0; i < 32; i++) {
            new_r[i] = l[i] ^ f_res[i];
        }
        memcpy(l, r, 32);
        memcpy(r, new_r, 32);
    }

    uint8_t pre_fp[64];
    memcpy(&pre_fp[0], r, 32);
    memcpy(&pre_fp[32], l, 32);

    uint8_t out_bits[64];
    for (size_t i = 0; i < 64; i++) {
        out_bits[i] = pre_fp[DES_FP[i] - 1];
    }

    for (size_t i = 0; i < 8; i++) {
        uint8_t b = 0;
        for (size_t j = 0; j < 8; j++) {
            b = (b << 1) | out_bits[i * 8 + j];
        }
        out_block[i] = b;
    }
}

void mr_des_ecb_encrypt(const uint8_t key[8], const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t subkeys[16][48];
    des_key_schedule(key, subkeys);
    for (size_t offset = 0; offset < len; offset += 8) {
        des_encrypt_block(&in[offset], &out[offset], subkeys);
    }
}
