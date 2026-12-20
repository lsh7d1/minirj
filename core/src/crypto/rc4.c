#include <string.h>
#include <stdint.h>
#include "minirj/crypto.h"

void mr_rc4(const uint8_t *key, size_t key_len, const uint8_t *in, size_t in_len, uint8_t *out) {
    if (!key || key_len == 0) {
        return;
    }

    uint8_t S[256];
    for (size_t i = 0; i < 256; i++) {
        S[i] = (uint8_t)i;
    }

    size_t j = 0;
    for (size_t i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % key_len]) & 0xFF;
        uint8_t tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
    }

    size_t i = 0;
    j = 0;
    for (size_t k = 0; k < in_len; k++) {
        i = (i + 1) & 0xFF;
        j = (j + S[i]) & 0xFF;
        uint8_t tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
        out[k] = in[k] ^ S[(S[i] + S[j]) & 0xFF];
    }
}

size_t mr_hide_radius_password(const uint8_t *password, size_t pwd_len,
                              const uint8_t authenticator[16],
                              const uint8_t *secret, size_t secret_len,
                              bool pad_empty,
                              uint8_t *out) {
    if (pwd_len == 0 && !pad_empty) {
        return 0;
    }

    size_t padded_length = ((pwd_len + 15) / 16) * 16;
    if (padded_length == 0) {
        padded_length = 16;
    }

    uint8_t padded[128];
    if (padded_length > sizeof(padded)) {
        return 0; /* Exceeds max supported password buffer */
    }

    memcpy(padded, password, pwd_len);
    memset(padded + pwd_len, 0, padded_length - pwd_len);

    uint8_t previous[16];
    memcpy(previous, authenticator, 16);

    uint8_t md5_buf[128];
    if (secret_len + 16 > sizeof(md5_buf)) {
        return 0;
    }

    memcpy(md5_buf, secret, secret_len);

    for (size_t offset = 0; offset < padded_length; offset += 16) {
        memcpy(md5_buf + secret_len, previous, 16);
        uint8_t mask[16];
        mr_md5(md5_buf, secret_len + 16, mask);

        for (size_t i = 0; i < 16; i++) {
            out[offset + i] = padded[offset + i] ^ mask[i];
            previous[i] = out[offset + i];
        }
    }

    return padded_length;
}
