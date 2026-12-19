#include <string.h>
#include "minirj/crypto.h"

static const uint32_t VZ_K[64] = {
    0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE,
    0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
    0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE,
    0x6B901122, 0xFD987163, 0xA679438E, 0x49B40821,
    0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA,
    0xD62F105D, 0x02442453, 0xD8A1E681, 0xE7D3FBC8,
    0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED,
    0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
    0xFFFA3492, 0x8771F681, 0x6D9D6122, 0xFDE5380C,
    0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
    0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05,
    0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
    0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039,
    0x655659C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
    0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1,
    0xF7537E82, 0xBD3AF335, 0x2AD7D2BB, 0xEB866391
};

static const uint8_t VZ_ROTATIONS[64] = {
    7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
    5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
    5, 11, 16, 23,  5, 11, 16, 23,  5, 11, 16, 23,  5, 11, 16, 23,
    6, 10, 15, 19,  6, 10, 15, 19,  6, 10, 15, 19,  6, 10, 15, 19
};

static uint32_t rol32(uint32_t value, uint32_t count) {
    return (value << count) | (value >> (32 - count));
}

static void vz_transform(uint32_t state[4], const uint8_t block[64]) {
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
        int32_t post_add;

        if (index < 16) {
            function = (b & c) | ((~b) & d);
            word_index = index;
            post_add = 2;
        } else if (index < 32) {
            function = (d & b) | ((~d) & c);
            word_index = (5 * index + 1) & 0x0F;
            post_add = -2;
        } else if (index < 48) {
            function = b ^ c ^ d;
            word_index = (3 * index + 5) & 0x0F;
            post_add = -1;
        } else {
            function = c ^ (b | (~d));
            word_index = (7 * index) & 0x0F;
            post_add = 1;
        }

        uint32_t extra = (index == 43) ? (uint32_t)block[9] : 0;
        uint32_t mixed = a + function + VZ_K[index] + words[word_index] + extra;
        uint32_t new_b = b + (uint32_t)post_add + rol32(mixed, VZ_ROTATIONS[index]);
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

void mr_md5_vz(const uint8_t *data, size_t len, uint8_t digest[16]) {
    uint32_t state[4] = { 0x50137246, 0x8ACF9DBE, 0xC9EFACED, 0x25647013 };
    uint64_t bit_len = (uint64_t)len * 8;

    uint8_t buffer[64];
    size_t offset = 0;

    /* Process full 64-byte blocks */
    while (offset + 64 <= len) {
        vz_transform(state, &data[offset]);
        offset += 64;
    }

    /* Remainder */
    size_t rem = len - offset;
    memcpy(buffer, &data[offset], rem);
    buffer[rem] = 0x80;
    rem++;

    if (rem > 56) {
        memset(&buffer[rem], 0, 64 - rem);
        vz_transform(state, buffer);
        memset(buffer, 0, 56);
    } else {
        memset(&buffer[rem], 0, 56 - rem);
    }

    for (size_t i = 0; i < 8; i++) {
        buffer[56 + i] = (uint8_t)((bit_len >> (i * 8)) & 0xFF);
    }
    vz_transform(state, buffer);

    for (size_t i = 0; i < 4; i++) {
        digest[i*4]     = (uint8_t)(state[i] & 0xFF);
        digest[i*4 + 1] = (uint8_t)((state[i] >> 8) & 0xFF);
        digest[i*4 + 2] = (uint8_t)((state[i] >> 16) & 0xFF);
        digest[i*4 + 3] = (uint8_t)((state[i] >> 24) & 0xFF);
    }
}

void mr_md5_vz_ascii(const uint8_t *data, size_t len, char hex_out[33]) {
    uint8_t digest[16];
    mr_md5_vz(data, len, digest);
    static const char hex_chars[] = "0123456789abcdef";
    for (size_t i = 0; i < 16; i++) {
        hex_out[i*2]     = hex_chars[(digest[i] >> 4) & 0x0F];
        hex_out[i*2 + 1] = hex_chars[digest[i] & 0x0F];
    }
    hex_out[32] = '\0';
}
