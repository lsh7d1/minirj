#include <string.h>
#include <stdint.h>
#include "minirj/protocol.h"

static const uint8_t HELLO_PREFIX1[6] = { 0x00, 0x00, 0x13, 0x11, 0x01, 0x06 };
static const uint8_t HELLO_PREFIX2[6] = { 0x00, 0x00, 0x13, 0x11, 0x01, 0x06 };
static const uint8_t HELLO_TRAILER[7] = { 0x00, 0x00, 0x13, 0x11, 0x01, 0x03, 0x00 };

static uint8_t reverse_bits(uint8_t v) {
    v = (uint8_t)(((v & 0x55) << 1) | ((v >> 1) & 0x55));
    v = (uint8_t)(((v & 0x33) << 2) | ((v >> 2) & 0x33));
    v = (uint8_t)(((v & 0x0F) << 4) | ((v >> 4) & 0x0F));
    return v;
}

void mr_hello_codec_transform(const uint8_t *in, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        out[i] = reverse_bits(in[i]) ^ 0xFF;
    }
}

void mr_hello_init(MRHelloCodec *codec, const uint8_t src_mac[MR_MAC_LEN],
                  const uint8_t dst_mac[MR_MAC_LEN], uint32_t seq_seed, uint32_t offset) {
    if (!codec) {
        return;
    }
    memcpy(codec->src_mac, src_mac, MR_MAC_LEN);
    memcpy(codec->dst_mac, dst_mac, MR_MAC_LEN);
    codec->sequence = seq_seed;
    codec->offset = offset;
    for (size_t i = 0; i < 16; i++) {
        codec->hello_ids[i] = 0x74;
    }
    codec->history_index = 0;
}

size_t mr_hello_build_frame(MRHelloCodec *codec, uint8_t *out, size_t max_len,
                           int32_t vlan_tci, uint16_t vlan_ethertype) {
    size_t header_len = 14 + (vlan_tci >= 0 ? 4 : 0);
    size_t total_len = header_len + 4 + 27; /* 45 untagged, 49 tagged */
    if (total_len > max_len) {
        return 0;
    }

    uint32_t sampled_id = codec->hello_ids[codec->history_index];
    if (sampled_id != 0x74) {
        for (size_t i = 0; i < 16; i++) {
            if (codec->hello_ids[i] == 0x74) {
                codec->hello_ids[i] = sampled_id;
            }
        }
    }

    codec->sequence = (codec->sequence + 1);
    uint32_t offset_counter = codec->sequence + codec->offset;
    uint32_t history_counter = codec->sequence + 0x74 - sampled_id;
    codec->history_index = (codec->history_index + 1) % 16;

    uint8_t plain[27];
    memcpy(&plain[0], HELLO_PREFIX1, 6);
    plain[6] = (uint8_t)((offset_counter >> 24) & 0xFF);
    plain[7] = (uint8_t)((offset_counter >> 16) & 0xFF);
    plain[8] = (uint8_t)((offset_counter >> 8) & 0xFF);
    plain[9] = (uint8_t)(offset_counter & 0xFF);

    memcpy(&plain[10], HELLO_PREFIX2, 6);
    plain[16] = (uint8_t)((history_counter >> 24) & 0xFF);
    plain[17] = (uint8_t)((history_counter >> 16) & 0xFF);
    plain[18] = (uint8_t)((history_counter >> 8) & 0xFF);
    plain[19] = (uint8_t)(history_counter & 0xFF);

    memcpy(&plain[20], HELLO_TRAILER, 7);

    uint8_t encoded_body[27];
    mr_hello_codec_transform(plain, encoded_body, 27);

    size_t off = 0;
    memcpy(&out[off], codec->dst_mac, 6); off += 6;
    memcpy(&out[off], codec->src_mac, 6); off += 6;

    if (vlan_tci >= 0) {
        out[off++] = (uint8_t)((vlan_ethertype >> 8) & 0xFF);
        out[off++] = (uint8_t)(vlan_ethertype & 0xFF);
        out[off++] = (uint8_t)(((uint16_t)vlan_tci >> 8) & 0xFF);
        out[off++] = (uint8_t)((uint16_t)vlan_tci & 0xFF);
    }

    out[off++] = (uint8_t)((MR_ETHERTYPE_8021X >> 8) & 0xFF);
    out[off++] = (uint8_t)(MR_ETHERTYPE_8021X & 0xFF);

    /* EAPOL: Version=1, Type=0xBF, Length=30 (27 body + 3) */
    out[off++] = 1;
    out[off++] = MR_EAPOL_RUIJIE;
    out[off++] = 0;
    out[off++] = 30;

    memcpy(&out[off], encoded_body, 27);
    off += 27;

    return off;
}
