#ifndef MINIRJ_CRYPTO_H
#define MINIRJ_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 1. Standard MD5 */
void mr_md5(const uint8_t *data, size_t len, uint8_t digest[16]);

/* 2. Ruijie CMD5ForVz */
void mr_md5_vz(const uint8_t *data, size_t len, uint8_t digest[16]);
void mr_md5_vz_ascii(const uint8_t *data, size_t len, char hex_out[33]);

/* 3. Ruijie custom DESTransform hash (returns 20 bytes) */
void mr_hash_des(const uint8_t *data, size_t len, uint8_t digest[20]);

/* 4. Standard DES ECB mode encryption */
void mr_des_ecb_encrypt(const uint8_t key[8], const uint8_t *in, size_t len, uint8_t *out);

/* 5. Ruijie custom RIPEMD-128 (returns 16 bytes) */
void mr_hash_ripemd128(const uint8_t *data, size_t len, uint8_t digest[16]);

/* 6. Ruijie custom Whirlpool */
extern const uint64_t MR_WHIRLPOOL_RC[11];
extern const uint64_t MR_WHIRLPOOL_C[8][256];
extern const uint64_t MR_WHIRLPOOL_V3_STATE[8];

void mr_whirlpool(const uint8_t *data, size_t len, const uint64_t initial_state[8], uint8_t digest[64]);

/* 7. Standard RC4 */
void mr_rc4(const uint8_t *key, size_t key_len, const uint8_t *in, size_t in_len, uint8_t *out);

/* 8. V3 Generator */
int mr_v3_select_mode(const uint8_t challenge[16]);
void mr_v3_generate_payload(const uint8_t challenge[16], int mode, char payload_out[129]);

/* 9. RADIUS password hiding */
size_t mr_hide_radius_password(const uint8_t *password, size_t pwd_len,
                              const uint8_t authenticator[16],
                              const uint8_t *secret, size_t secret_len,
                              bool pad_empty,
                              uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif /* MINIRJ_CRYPTO_H */
