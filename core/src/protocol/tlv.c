#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "minirj/protocol.h"
#include "minirj/crypto.h"

static const uint8_t SMI_MAGIC[4] = { 0x00, 0x00, 0x13, 0x11 };

static uint8_t rev8(uint8_t v) {
    v = (uint8_t)(((v & 0x55) << 1) | ((v >> 1) & 0x55));
    v = (uint8_t)(((v & 0x33) << 2) | ((v >> 2) & 0x33));
    v = (uint8_t)(((v & 0x0F) << 4) | ((v >> 4) & 0x0F));
    return v;
}

static size_t append_vsa(uint8_t *out, size_t max_len, size_t cur_offset,
                        uint8_t kind, const uint8_t *payload, size_t payload_len) {
    if (payload_len > 247) {
        return 0;
    }
    size_t vsa_len = 8 + payload_len;
    if (cur_offset + vsa_len > max_len) {
        return 0;
    }

    out[cur_offset++] = 0x1A;
    out[cur_offset++] = (uint8_t)vsa_len;
    memcpy(&out[cur_offset], SMI_MAGIC, 4);
    cur_offset += 4;
    out[cur_offset++] = kind;
    out[cur_offset++] = (uint8_t)(payload_len + 2);
    if (payload_len > 0 && payload) {
        memcpy(&out[cur_offset], payload, payload_len);
        cur_offset += payload_len;
    }
    return cur_offset;
}

size_t mr_encode_legacy_trailer(const MRConfig *cfg,
                               const MRNetworkSnapshot *snapshot,
                               uint8_t dhcp_auth_phase,
                               const uint8_t *challenge_16,
                               uint8_t logoff_reason,
                               uint8_t *out, size_t max_len) {
    if (!cfg || !out || max_len < 600) {
        return 0;
    }

    /* 1. Build prefix: magic (4) + dhcp_flag (1) + fake_ip (4) + fake_mask (4) + fake_gw (4) + fake_dns (4) = 21 bytes */
    uint8_t prefix[23];
    memcpy(&prefix[0], SMI_MAGIC, 4);
    prefix[4] = (cfg->dhcp_mode == 1) ? 1 : 0;
    if (snapshot && (!cfg->dhcp_mode || dhcp_auth_phase == 2)) {
        memcpy(&prefix[5], snapshot->ip, 4);
        memcpy(&prefix[9], snapshot->netmask, 4);
        memcpy(&prefix[13], snapshot->gateway, 4);
        memcpy(&prefix[17], snapshot->dns, 4);
    } else {
        memset(&prefix[5], 0, 16);
    }

    /* CRC-16/CCITT-FALSE: poly 0x1021, init 0 */
    uint16_t crc = 0;
    for (size_t i = 0; i < 21; i++) {
        crc ^= (uint16_t)prefix[i] << 8;
        for (int b = 0; b < 8; b++) {
            crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
        }
    }
    prefix[21] = (uint8_t)((crc >> 8) & 0xFF);
    prefix[22] = (uint8_t)(crc & 0xFF);

    /* Encode prefix with bit-reverse and invert */
    for (size_t i = 0; i < 23; i++) {
        out[i] = rev8(prefix[i]) ^ 0xFF;
    }
    size_t off = 23;

    /* Magic (4) */
    memcpy(&out[off], SMI_MAGIC, 4); off += 4;

    /* Client version payload (36 bytes: 32 bytes program_name + 4 bytes version) */
    memset(&out[off], 0, 32);
    memcpy(&out[off], "8021x.exe", sizeof("8021x.exe"));
    off += 32;
    memcpy(&out[off], cfg->client_version, 4);
    off += 4;

    /* Logoff reason (1) */
    out[off++] = logoff_reason;

    /* Magic (4) */
    memcpy(&out[off], SMI_MAGIC, 4); off += 4;

    /* Properties length placeholder (2 bytes) */
    size_t len_pos = off;
    off += 2;
    size_t props_start = off;

    /* Append VSAs */
    /* 0x18: dhcp_mode (4 bytes) */
    uint8_t dhcp_val[4] = { 0, 0, 0, (uint8_t)(cfg->dhcp_mode ? 1 : 0) };
    off = append_vsa(out, max_len, off, 0x18, dhcp_val, 4);

    /* 0x2D: MAC (6 bytes) */
    off = append_vsa(out, max_len, off, 0x2D, cfg->mac_addr, 6);

    /* 0x63: dhcp_auth_phase if dhcp_mode && phase */
    if (cfg->dhcp_mode && dhcp_auth_phase > 0) {
        uint8_t p = dhcp_auth_phase;
        off = append_vsa(out, max_len, off, 0x63, &p, 1);
    }

    /* 0x2F: Password */
    if (challenge_16 != NULL) {
        uint8_t cipher[128];
        size_t cipher_len = mr_hide_radius_password(cfg->password_gb, cfg->password_gb_len,
                                                   challenge_16,
                                                   cfg->username_gb, cfg->username_gb_len,
                                                   true, cipher);
        off = append_vsa(out, max_len, off, 0x2F, cipher, cipher_len);
    } else {
        off = append_vsa(out, max_len, off, 0x2F, NULL, 0);
    }

    /* 0x76: Alternate DNS */
    if (snapshot && snapshot->alternate_dns_len > 0 && (!cfg->dhcp_mode || dhcp_auth_phase == 2)) {
        off = append_vsa(out, max_len, off, 0x76, snapshot->alternate_dns, snapshot->alternate_dns_len);
    } else {
        off = append_vsa(out, max_len, off, 0x76, NULL, 0);
    }

    /* IPv6 placeholders: 0x35 (1), 0x36 (16), 0x38 (16), 0x4E (16) */
    uint8_t ipv6_zeros[16] = {0};
    uint8_t ipv6_flag = 0;
    off = append_vsa(out, max_len, off, 0x35, &ipv6_flag, 1);
    off = append_vsa(out, max_len, off, 0x36, ipv6_zeros, 16);
    off = append_vsa(out, max_len, off, 0x38, ipv6_zeros, 16);
    off = append_vsa(out, max_len, off, 0x4E, ipv6_zeros, 16);

    /* 0x4D: V3 check code (128 ASCII bytes) */
    char v3_payload[129];
    uint8_t v3_challenge[16];
    if (challenge_16 != NULL) {
        memcpy(v3_challenge, challenge_16, 16);
    } else {
        memset(v3_challenge, 0, 16);
    }
    mr_v3_generate_payload(v3_challenge, -1, v3_payload);
    off = append_vsa(out, max_len, off, 0x4D, (const uint8_t *)v3_payload, 128);

    /* 0x39: Service name (32 bytes) */
    uint8_t sname[32] = {0};
    if (cfg->service_name_gb_len > 0) {
        size_t cplen = (cfg->service_name_gb_len < 32) ? cfg->service_name_gb_len : 32;
        memcpy(sname, cfg->service_name_gb, cplen);
    }
    off = append_vsa(out, max_len, off, 0x39, sname, 32);

    /* 0x54: Hard disk SN (64 bytes) */
    uint8_t sn[64] = {0};
    memcpy(sn, "Static:AB45A862", sizeof("Static:AB45A862"));
    off = append_vsa(out, max_len, off, 0x54, sn, 64);

    /* 0x55: Security domain (empty) */
    off = append_vsa(out, max_len, off, 0x55, NULL, 0);

    /* 0x62: Security check result (1 byte) */
    uint8_t sec_chk = (challenge_16 != NULL) ? 1 : 0;
    off = append_vsa(out, max_len, off, 0x62, &sec_chk, 1);

    /* 0x6B: Security probe (1 byte) */
    uint8_t sec_probe = 0;
    off = append_vsa(out, max_len, off, 0x6B, &sec_probe, 1);

    /* 0x7E: OS code (8 bytes) */
    static const uint8_t os_code[8] = { 0, 0, 1, 0, 0, 4, 0, 0 };
    off = append_vsa(out, max_len, off, 0x7E, os_code, 8);

    /* 0x70: OS bits (0x40 = 64-bit) */
    uint8_t os_bits = 0x40;
    off = append_vsa(out, max_len, off, 0x70, &os_bits, 1);

    /* 0x6F: Client ver string with NUL */
    size_t cver_len = strlen(cfg->client_ver) + 1;
    off = append_vsa(out, max_len, off, 0x6F, (const uint8_t *)cfg->client_ver, cver_len);

    /* 0x79: Direct comm version (0x02) */
    uint8_t direct_comm = 0x02;
    off = append_vsa(out, max_len, off, 0x79, &direct_comm, 1);

    /* Fill in total properties length */
    size_t props_len = off - props_start;
    out[len_pos]     = (uint8_t)((props_len >> 8) & 0xFF);
    out[len_pos + 1] = (uint8_t)(props_len & 0xFF);

    return off;
}

bool mr_parse_server_private_properties(const uint8_t *data, size_t len,
                                       MRHelloConfig *hello_cfg,
                                       char *msg_out, size_t msg_max_len) {
    if (hello_cfg) {
        hello_cfg->present = false;
        hello_cfg->enabled = false;
        hello_cfg->offset = 0;
        hello_cfg->interval_ms = 0;
    }
    if (msg_out && msg_max_len > 0) {
        msg_out[0] = '\0';
    }
    if (!data || len < 6) {
        return false;
    }
    if (memcmp(data, SMI_MAGIC, 4) != 0) {
        return false;
    }

    size_t msg_len = ((size_t)data[4] << 8) | data[5];
    size_t end = 6 + msg_len;
    if (len < end) {
        return false;
    }

    if (msg_out && msg_max_len > 0) {
        size_t cplen = (msg_len < msg_max_len - 1) ? msg_len : (msg_max_len - 1);
        memcpy(msg_out, &data[6], cplen);
        msg_out[cplen] = '\0';
    }

    /* Look for Hello block: fixed block (111 bytes) starts at end = 6 + msg_len.
     * The record count byte is at data[msg_len + 0x74] (i.e. end + 110).
     * The fixed block ends at msg_len + 0x75 (i.e. end + 111).
     * q = msg_len + 0x75 + count * 32.
     * h = q + 12 (after two 6-byte flag blocks).
     */
    if (len >= msg_len + 0x75 && memcmp(&data[end], SMI_MAGIC, 4) == 0) {
        uint8_t record_count = data[msg_len + 0x74];
        size_t q = msg_len + 0x75 + (size_t)record_count * 32;
        size_t h = q + 12;
        if (len < h + 15) {
            return false;
        }
        for (size_t i = q; i < h; i += 6) {
            if (memcmp(data + i, SMI_MAGIC, 4) != 0 || data[i + 4] != 1 || data[i + 5] > 1) {
                return false;
            }
        }
        uint8_t decoded[15];
        mr_hello_codec_transform(&data[h], decoded, 15);
        uint32_t seconds = ((uint32_t)decoded[10] << 24) | ((uint32_t)decoded[11] << 16) |
                           ((uint32_t)decoded[12] << 8) | decoded[13];
        if (memcmp(decoded, SMI_MAGIC, 4) != 0 || decoded[4] != 0x0A ||
            (decoded[5] && seconds > UINT32_MAX / 1000)) {
            return false;
        }
        if (hello_cfg) {
            hello_cfg->present = true;
            hello_cfg->enabled = decoded[5] != 0;
            hello_cfg->offset = ((uint32_t)decoded[6] << 24) | ((uint32_t)decoded[7] << 16) |
                                ((uint32_t)decoded[8] << 8) | decoded[9];
            hello_cfg->interval_ms = seconds * 1000;
        }
    } else if (len != end) {
        return false;
    }

    return true;
}
