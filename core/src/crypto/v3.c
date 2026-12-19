#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include "minirj/crypto.h"

static const uint8_t KEY_SEL12[8] = { 0x76, 0x2a, 0x24, 0x21, 0x31, 0x64, 0x33, 0x56 };
static const uint8_t KEY_SEL4[8]  = { 0x7b, 0x3f, 0x5e, 0x39, 0x2a, 0x7e, 0x21, 0x6f };

static const uint8_t APP_SHA[20] = {
    0xbb, 0x9e, 0xd2, 0x5c, 0x67, 0x21, 0x89, 0x83, 0xba, 0xfd,
    0xd6, 0x92, 0xcf, 0x6d, 0x90, 0x6c, 0x6c, 0x59, 0x9f, 0xb8
};

static const uint8_t APP_ARX[16] = {
    0xa5, 0x92, 0x5f, 0xe1, 0xe0, 0xc7, 0x9e, 0x21,
    0x38, 0x01, 0xb9, 0xe5, 0x39, 0x45, 0xad, 0xf6
};

static const uint8_t APP_TIGER[24] = {
    0x4a, 0x88, 0x5b, 0x75, 0x1b, 0x2e, 0x2a, 0x90,
    0x3d, 0xed, 0x85, 0x9d, 0x25, 0x05, 0x50, 0xda,
    0x1f, 0x67, 0xea, 0xa4, 0x24, 0x74, 0xb1, 0x71
};

static const char HEX_CHARS[] = "0123456789abcdef";

int mr_v3_select_mode(const uint8_t challenge[16]) {
    int32_t c1 = (challenge[1] < 0x80) ? challenge[1] : (int32_t)challenge[1] - 0x100;
    int32_t c4 = (challenge[4] < 0x80) ? challenge[4] : (int32_t)challenge[4] - 0x100;
    uint32_t sum = (uint32_t)(c1 + c4);
    return (int)(sum % 5);
}

static void selector_0(const uint8_t c[16], char payload_out[129]) {
    char md5_hex[33];
    mr_md5_vz_ascii(c, 16, md5_hex);

    uint8_t buf[56];
    memcpy(&buf[0], md5_hex, 20);
    memcpy(&buf[20], &c[0], 6);
    memcpy(&buf[26], APP_SHA, 20);
    memcpy(&buf[46], &c[6], 10);

    buf[1]  = (uint8_t)(buf[3] + 1);
    buf[3]  = (uint8_t)(buf[5] - 3);
    buf[7]  = (uint8_t)(buf[11] + 5);
    buf[11] = (uint8_t)(buf[13] - 7);
    buf[13] = (uint8_t)(buf[17] + 11);
    buf[17] = (uint8_t)(buf[19] - 13);
    buf[23] = (uint8_t)(buf[27] + 17);

    uint8_t digest[64];
    mr_whirlpool(buf, 56, MR_WHIRLPOOL_V3_STATE, digest);

    size_t out_idx = 0;
    /* 0..16 forward (17 bytes) */
    for (size_t i = 0; i <= 16; i++) {
        payload_out[out_idx++] = HEX_CHARS[(digest[i] >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[digest[i] & 0x0F];
    }
    /* 63..17 reverse (47 bytes) */
    for (int i = 63; i >= 17; i--) {
        payload_out[out_idx++] = HEX_CHARS[(digest[i] >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[digest[i] & 0x0F];
    }
    payload_out[128] = '\0';
}

static void selector_1(const uint8_t c[16], char payload_out[129]) {
    uint8_t des_out[16];
    mr_des_ecb_encrypt(KEY_SEL12, c, 16, des_out);

    char str1[160];
    size_t len1 = 0;

    static const uint8_t arx_indices[] = { 15, 14, 13, 12, 11, 10, 9, 8, 0, 1, 2, 3, 4, 5 };
    for (size_t i = 0; i < sizeof(arx_indices); i++) {
        uint8_t b = APP_ARX[arx_indices[i]];
        str1[len1++] = HEX_CHARS[(b >> 4) & 0x0F];
        str1[len1++] = HEX_CHARS[b & 0x0F];
    }

    char str2[160];
    size_t len2 = 0;

    for (int i = 15; i >= 0; i--) {
        uint8_t val = des_out[i];
        if (i % 2 == 0) {
            if (val < 0x80) {
                str2[len2++] = HEX_CHARS[(val >> 4) & 0x0F];
                str2[len2++] = HEX_CHARS[val & 0x0F];
            } else {
                len2 += (size_t)sprintf(&str2[len2], "ffffff%02x", val);
            }
        } else {
            if (val < 0x80) {
                str1[len1++] = HEX_CHARS[(val >> 4) & 0x0F];
                str1[len1++] = HEX_CHARS[val & 0x0F];
            } else {
                len1 += (size_t)sprintf(&str1[len1], "ffffff%02x", val);
            }
        }
    }

    /* intermediate = (str1 + str2)[:64] */
    uint8_t intermediate[64];
    size_t copied = 0;
    size_t copy_str1 = (len1 < 64) ? len1 : 64;
    memcpy(intermediate, str1, copy_str1);
    copied += copy_str1;
    if (copied < 64) {
        size_t copy_str2 = (len2 < (64 - copied)) ? len2 : (64 - copied);
        memcpy(&intermediate[copied], str2, copy_str2);
        copied += copy_str2;
    }

    uint8_t digest[64];
    mr_whirlpool(intermediate, copied, MR_WHIRLPOOL_V3_STATE, digest);

    size_t out_idx = 0;
    /* Strict reverse 63..0 */
    for (int i = 63; i >= 0; i--) {
        payload_out[out_idx++] = HEX_CHARS[(digest[i] >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[digest[i] & 0x0F];
    }
    payload_out[128] = '\0';
}

static void selector_2(const uint8_t c[16], char payload_out[129]) {
    uint8_t des_out[16];
    mr_des_ecb_encrypt(KEY_SEL12, c, 16, des_out);

    uint8_t intermediate[48];
    memcpy(&intermediate[0],  &APP_ARX[10], 6);
    memcpy(&intermediate[6],  &des_out[0],  16);
    memcpy(&intermediate[22], &APP_ARX[0],  10);
    memcpy(&intermediate[32], &c[0],        16);

    uint8_t digest[64];
    mr_whirlpool(intermediate, 48, MR_WHIRLPOOL_V3_STATE, digest);

    size_t out_idx = 0;
    /* top: 63..32 reverse, ((digest[i] - i) & 0xFF) */
    for (int i = 63; i >= 32; i--) {
        uint8_t b = (uint8_t)(digest[i] - (uint8_t)i);
        payload_out[out_idx++] = HEX_CHARS[(b >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[b & 0x0F];
    }
    /* bot: 0..31 forward */
    for (size_t i = 0; i < 32; i++) {
        uint8_t b = digest[i];
        payload_out[out_idx++] = HEX_CHARS[(b >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[b & 0x0F];
    }
    payload_out[128] = '\0';
}

static void selector_3(const uint8_t c[16], char payload_out[129]) {
    uint8_t sha1_out[20];
    mr_hash_des(c, 16, sha1_out);

    uint8_t intermediate[60];
    memcpy(&intermediate[0],  &APP_TIGER[0], 24);
    memcpy(&intermediate[24], &c[0],         9);
    intermediate[33] = 0x00;
    memcpy(&intermediate[34], &sha1_out[0],  20);
    memcpy(&intermediate[54], &c[8],         6);

    uint8_t digest[64];
    mr_whirlpool(intermediate, 60, MR_WHIRLPOOL_V3_STATE, digest);

    size_t out_idx = 0;
    /* top: 63..48 reverse, ((digest[i] - i) & 0xFF) */
    for (int i = 63; i >= 48; i--) {
        uint8_t b = (uint8_t)(digest[i] - (uint8_t)i);
        payload_out[out_idx++] = HEX_CHARS[(b >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[b & 0x0F];
    }
    /* bot: 0..47 forward */
    for (size_t i = 0; i < 48; i++) {
        uint8_t b = digest[i];
        payload_out[out_idx++] = HEX_CHARS[(b >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[b & 0x0F];
    }
    payload_out[128] = '\0';
}

static void selector_4(const uint8_t c[16], char payload_out[129]) {
    uint8_t arx_out[16];
    mr_hash_ripemd128(c, 16, arx_out);

    uint8_t intermediate[48];
    memcpy(&intermediate[0],  &APP_TIGER[0], 16);
    memcpy(&intermediate[16], &c[0],         9);
    intermediate[25] = 0x48;
    memcpy(&intermediate[26], &arx_out[0],   16);
    memcpy(&intermediate[42], &c[10],        6);

    uint8_t digest[64];
    mr_whirlpool(intermediate, 48, MR_WHIRLPOOL_V3_STATE, digest);

    uint8_t des_out[64];
    mr_des_ecb_encrypt(KEY_SEL4, digest, 64, des_out);

    size_t out_idx = 0;
    /* bot: 0..31 forward */
    for (size_t i = 0; i < 32; i++) {
        uint8_t b = des_out[i];
        payload_out[out_idx++] = HEX_CHARS[(b >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[b & 0x0F];
    }
    /* top: 63..32 reverse, ((des_out[i] + (i & 1)) & 0xFF) */
    for (int i = 63; i >= 32; i--) {
        uint8_t b = (uint8_t)(des_out[i] + (i & 1));
        payload_out[out_idx++] = HEX_CHARS[(b >> 4) & 0x0F];
        payload_out[out_idx++] = HEX_CHARS[b & 0x0F];
    }
    payload_out[128] = '\0';
}

void mr_v3_generate_payload(const uint8_t challenge[16], int mode, char payload_out[129]) {
    if (mode < 0 || mode > 4) {
        mode = mr_v3_select_mode(challenge);
    }
    switch (mode) {
        case 0: selector_0(challenge, payload_out); break;
        case 1: selector_1(challenge, payload_out); break;
        case 2: selector_2(challenge, payload_out); break;
        case 3: selector_3(challenge, payload_out); break;
        case 4: selector_4(challenge, payload_out); break;
        default: break;
    }
}
