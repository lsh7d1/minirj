#ifndef MINIRJ_PROTOCOL_H
#define MINIRJ_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "minirj/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MR_ETHERTYPE_8021X 0x888E
#define MR_ETHERTYPE_VLAN  0x8100
#define MR_ETHERTYPE_QINQ  0x88A8

#define MR_EAPOL_EAPPACKET 0
#define MR_EAPOL_START     1
#define MR_EAPOL_LOGOFF    2
#define MR_EAPOL_KEY       3
#define MR_EAPOL_ASF_ALERT 4
#define MR_EAPOL_RUIJIE    0xBF

#define MR_EAP_CODE_REQUEST  1
#define MR_EAP_CODE_RESPONSE 2
#define MR_EAP_CODE_SUCCESS  3
#define MR_EAP_CODE_FAILURE  4

#define MR_EAP_TYPE_IDENTITY     1
#define MR_EAP_TYPE_NOTIFICATION 2
#define MR_EAP_TYPE_NAK          3
#define MR_EAP_TYPE_MD5          4
#define MR_EAP_TYPE_OTP          5
#define MR_EAP_TYPE_GTC          6

typedef struct {
    uint8_t  src_mac[MR_MAC_LEN];
    uint8_t  dst_mac[MR_MAC_LEN];
    int32_t  vlan_tci;         /* -1 if untagged, else 0..4095 */
    uint16_t vlan_ethertype;
    uint8_t  eapol_version;
    uint8_t  eapol_type;
    uint16_t eapol_len;
    bool     is_eap;
    uint8_t  eap_code;
    uint8_t  eap_id;
    uint16_t eap_len;
    uint8_t  eap_type;
    const uint8_t *eap_data;
    size_t   eap_data_len;
    const uint8_t *trailer;    /* Vendor trailer outside EAPOL */
    size_t   trailer_len;
    bool     valid;
} MRParsedFrame;

typedef struct {
    bool     present;
    bool     enabled;
    uint32_t offset;
    uint32_t interval_ms;
} MRHelloConfig;

/* 1. Frame parser */
bool mr_parse_frame(const uint8_t *data, size_t len, MRParsedFrame *out);

/* 2. EAPOL builders */
size_t mr_build_start(uint8_t *out, size_t max_len,
                     const uint8_t src_mac[MR_MAC_LEN],
                     const uint8_t dst_mac[MR_MAC_LEN],
                     int32_t vlan_tci, uint16_t vlan_ethertype,
                     const uint8_t *vendor_data, size_t vendor_len);

size_t mr_build_logoff(uint8_t *out, size_t max_len,
                      const uint8_t src_mac[MR_MAC_LEN],
                      const uint8_t dst_mac[MR_MAC_LEN],
                      int32_t vlan_tci, uint16_t vlan_ethertype,
                      const uint8_t *vendor_data, size_t vendor_len);

size_t mr_build_response_identity(uint8_t *out, size_t max_len,
                                 const uint8_t src_mac[MR_MAC_LEN],
                                 const uint8_t dst_mac[MR_MAC_LEN],
                                 int32_t vlan_tci, uint16_t vlan_ethertype,
                                 uint8_t eap_id,
                                 const uint8_t *username, size_t user_len,
                                 const uint8_t *vendor_data, size_t vendor_len);

size_t mr_build_response_md5(uint8_t *out, size_t max_len,
                            const uint8_t src_mac[MR_MAC_LEN],
                            const uint8_t dst_mac[MR_MAC_LEN],
                            int32_t vlan_tci, uint16_t vlan_ethertype,
                            uint8_t eap_id,
                            const uint8_t md5_digest[16],
                            const uint8_t *username, size_t user_len,
                            const uint8_t *vendor_data, size_t vendor_len,
                            bool vendor_in_eap);

size_t mr_build_response_nak(uint8_t *out, size_t max_len,
                            const uint8_t src_mac[MR_MAC_LEN],
                            const uint8_t dst_mac[MR_MAC_LEN],
                            int32_t vlan_tci, uint16_t vlan_ethertype,
                            uint8_t eap_id);

size_t mr_build_response_notification(uint8_t *out, size_t max_len,
                                     const uint8_t src_mac[MR_MAC_LEN],
                                     const uint8_t dst_mac[MR_MAC_LEN],
                                     int32_t vlan_tci, uint16_t vlan_ethertype,
                                     uint8_t eap_id);

/* 3. Ruijie Hello Codec */
typedef struct {
    uint8_t  src_mac[MR_MAC_LEN];
    uint8_t  dst_mac[MR_MAC_LEN];
    uint32_t sequence;
    uint32_t offset;
    uint32_t hello_ids[16];
    size_t   history_index;
} MRHelloCodec;

void mr_hello_init(MRHelloCodec *codec, const uint8_t src_mac[MR_MAC_LEN],
                  const uint8_t dst_mac[MR_MAC_LEN], uint32_t seq_seed, uint32_t offset);
size_t mr_hello_build_frame(MRHelloCodec *codec, uint8_t *out, size_t max_len,
                           int32_t vlan_tci, uint16_t vlan_ethertype);
void mr_hello_codec_transform(const uint8_t *in, uint8_t *out, size_t len);

/* 4. Ruijie Legacy Trailer Encoder */
size_t mr_encode_legacy_trailer(const MRConfig *cfg,
                               const MRNetworkSnapshot *snapshot,
                               uint8_t dhcp_auth_phase,
                               const uint8_t *challenge_16, /* NULL for Start/Identity/Logoff */
                               uint8_t logoff_reason,
                               uint8_t *out, size_t max_len);

/* 5. Server Private Properties Parser (from EAP-Success / EAP-Failure data) */
bool mr_parse_server_private_properties(const uint8_t *data, size_t len,
                                       MRHelloConfig *hello_cfg,
                                       char *msg_out, size_t msg_max_len);

#ifdef __cplusplus
}
#endif

#endif /* MINIRJ_PROTOCOL_H */
