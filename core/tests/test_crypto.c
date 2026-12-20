#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "minirj/crypto.h"

static void hex_dump(const uint8_t *data, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i*2]     = hex[(data[i] >> 4) & 0x0F];
        out[i*2 + 1] = hex[data[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

void test_crypto_all(void) {
    printf("[*] Running Crypto Tests...\n");

    /* 1. Standard MD5 test vectors */
    {
        uint8_t d[16];
        char hex[33];
        mr_md5((const uint8_t *)"abc", 3, d);
        hex_dump(d, 16, hex);
        assert(strcmp(hex, "900150983cd24fb0d6963f7d28e17f72") == 0);
    }

    /* 2. RC4 test vector */
    {
        const uint8_t key[] = "Key";
        const uint8_t in[] = "Plaintext";
        uint8_t out[16];
        char hex[33];
        mr_rc4(key, 3, in, 9, out);
        hex_dump(out, 9, hex);
        assert(strcmp(hex, "bbf316e8d940af0ad3") == 0);
    }

    /* 3. Challenge c = 0x00..0x0F */
    uint8_t c[16];
    for (size_t i = 0; i < 16; i++) {
        c[i] = (uint8_t)i;
    }

    /* MD5-Vz */
    {
        uint8_t d[16];
        char hex[33];
        mr_md5_vz(c, 16, d);
        hex_dump(d, 16, hex);
        assert(strcmp(hex, "e347f74a391d14f1afd942b804914133") == 0);

        char ascii[33];
        mr_md5_vz_ascii(c, 16, ascii);
        assert(strcmp(ascii, "e347f74a391d14f1afd942b804914133") == 0);
    }

    /* RIPEMD-128 */
    {
        uint8_t d[16];
        char hex[33];
        mr_hash_ripemd128(c, 16, d);
        hex_dump(d, 16, hex);
        assert(strcmp(hex, "4f3c4516e0771060528fd00e8ba819a9") == 0);
    }

    /* hash_des */
    {
        uint8_t d[20];
        char hex[41];
        mr_hash_des(c, 16, d);
        hex_dump(d, 20, hex);
        assert(strcmp(hex, "3c48c87e9c9182de3ef6180d7c623f0a939f4131") == 0);
    }

    /* des_ecb */
    {
        const uint8_t key[8] = { 0x76, 0x2a, 0x24, 0x21, 0x31, 0x64, 0x33, 0x56 };
        uint8_t out[16];
        char hex[33];
        mr_des_ecb_encrypt(key, c, 16, out);
        hex_dump(out, 16, hex);
        assert(strcmp(hex, "8b7686ea8c642b70cc351e60d2d1efc6") == 0);
    }

    /* whirlpool with V3_STATE */
    {
        uint8_t d[64];
        char hex[129];
        mr_whirlpool(c, 16, MR_WHIRLPOOL_V3_STATE, d);
        hex_dump(d, 64, hex);
        assert(strcmp(hex, "fe257ee6a7555aa1f02753a94fb84e9e163a6d088ed92098328d265486bd1ca33f7062b88a112dde45812b89b0796f70d79527dd3a8ebccea434c881d18add60") == 0);
    }

    /* V3 selector mode & 5 selector outputs */
    {
        int mode = mr_v3_select_mode(c);
        assert(mode == 0);

        char payload[129];
        /* Mode 0 */
        mr_v3_generate_payload(c, 0, payload);
        assert(strcmp(payload, "1aba43624a348e2800d116e65e75427ecd1eec26a878294c65dba744b7f2b549cc20416fff6bb522d083f50cf930100c0019391f013ea150a8733e602e5c6e29") == 0);

        /* Mode 1 */
        mr_v3_generate_payload(c, 1, payload);
        assert(strcmp(payload, "d527e0440b61939a0b78621c430ff138a767e720d726d62140ff49a104d28285ebc2edd2d37c79e19fc066514b4e14d2cc3b8fe96b27882464103bfc365b08d8") == 0);

        /* Mode 2 */
        mr_v3_generate_payload(c, 2, payload);
        assert(strcmp(payload, "bd3c457b8a885478337b92cd19be42a605485c9f0cf7047e504594fe3f4f1df0d9dcc7cdcfb71ff36e6adafd3117dce74072581e960d8b2c4972f0257558641b") == 0);

        /* Mode 3 */
        mr_v3_generate_payload(c, 3, payload);
        assert(strcmp(payload, "4f2456c3baf5554b97177857704ef545915b2f0dc27d22f18a0b91d1142878383df347e3960354246270d9a77a4df6e51eb5666d1844ecec43ca16b3497aaf9d") == 0);

        /* Mode 4 */
        mr_v3_generate_payload(c, 4, payload);
        assert(strcmp(payload, "3791b57318c9ab32f1c59d4638049e30a6c038ee10060810fbfe607513cbc62ede8955f4b1de226df6009a233fda866d27961610d4cd8e6649485d30b0759212") == 0);
    }

    /* RADIUS password hiding */
    {
        const uint8_t pwd[] = "secret";
        const uint8_t user[] = "student";
        const uint8_t auth[16] = {0};
        uint8_t out[32];
        size_t out_len = mr_hide_radius_password(pwd, 6, auth, user, 7, false, out);
        assert(out_len == 16);
    }

    printf("[+] All Crypto Tests Passed!\n");
}
