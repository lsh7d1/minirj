#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "minirj/protocol.h"

bool mr_parse_frame(const uint8_t *data, size_t len, MRParsedFrame *out) {
    if (!data || len < 14 || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->vlan_tci = -1;

    memcpy(out->dst_mac, &data[0], 6);
    memcpy(out->src_mac, &data[6], 6);

    size_t off = 12;
    uint16_t ethertype = ((uint16_t)data[off] << 8) | data[off + 1];

    if (ethertype == MR_ETHERTYPE_VLAN || ethertype == MR_ETHERTYPE_QINQ) {
        if (len < 18) {
            return false;
        }
        out->vlan_ethertype = ethertype;
        out->vlan_tci = (int32_t)(((uint16_t)data[off + 2] << 8) | data[off + 3]);
        off += 4;
        ethertype = ((uint16_t)data[off] << 8) | data[off + 1];
    }

    if (ethertype != MR_ETHERTYPE_8021X) {
        return false;
    }
    off += 2;

    if (len < off + 4) {
        return false;
    }

    out->eapol_version = data[off];
    out->eapol_type    = data[off + 1];
    out->eapol_len     = ((uint16_t)data[off + 2] << 8) | data[off + 3];
    off += 4;

    size_t eapol_body_end = off + out->eapol_len;
    if (len < eapol_body_end) {
        /* Truncated EAPOL body */
        return false;
    }

    if (out->eapol_type == MR_EAPOL_EAPPACKET) {
        if (out->eapol_len < 4) {
            return false;
        }
        out->is_eap   = true;
        out->eap_code = data[off];
        out->eap_id   = data[off + 1];
        out->eap_len  = ((uint16_t)data[off + 2] << 8) | data[off + 3];

        if (out->eap_len < 4 || out->eap_len > out->eapol_len) {
            return false;
        }

        if (out->eap_code == MR_EAP_CODE_SUCCESS || out->eap_code == MR_EAP_CODE_FAILURE) {
            /* Result properties extend to the EAPOL boundary, never into Ethernet padding. */
            out->eap_data = &data[off + 4];
            out->eap_data_len = out->eapol_len - 4;
        } else if (out->eap_len >= 5 && out->eap_len == out->eapol_len) {
            out->eap_type = data[off + 4];
            out->eap_data = &data[off + 5];
            out->eap_data_len = out->eap_len - 5;
        } else {
            return false;
        }
    }

    if (len > eapol_body_end) {
        out->trailer = &data[eapol_body_end];
        out->trailer_len = len - eapol_body_end;
    }

    out->valid = true;
    return true;
}

static size_t build_base_frame(uint8_t *out, size_t max_len,
                              const uint8_t src_mac[6],
                              const uint8_t dst_mac[6],
                              int32_t vlan_tci, uint16_t vlan_ethertype,
                              uint8_t eapol_type,
                              const uint8_t *payload, size_t payload_len,
                              const uint8_t *trailer, size_t trailer_len) {
    size_t header_len = 14 + (vlan_tci >= 0 ? 4 : 0);
    size_t total_len = header_len + 4 + payload_len + trailer_len;
    if (total_len > max_len) {
        return 0;
    }

    size_t off = 0;
    memcpy(&out[off], dst_mac, 6); off += 6;
    memcpy(&out[off], src_mac, 6); off += 6;

    if (vlan_tci >= 0) {
        out[off++] = (uint8_t)((vlan_ethertype >> 8) & 0xFF);
        out[off++] = (uint8_t)(vlan_ethertype & 0xFF);
        out[off++] = (uint8_t)(((uint16_t)vlan_tci >> 8) & 0xFF);
        out[off++] = (uint8_t)((uint16_t)vlan_tci & 0xFF);
    }

    out[off++] = (uint8_t)((MR_ETHERTYPE_8021X >> 8) & 0xFF);
    out[off++] = (uint8_t)(MR_ETHERTYPE_8021X & 0xFF);

    /* EAPOL Header: Version=1, Type, Length */
    out[off++] = 1;
    out[off++] = eapol_type;
    out[off++] = (uint8_t)((payload_len >> 8) & 0xFF);
    out[off++] = (uint8_t)(payload_len & 0xFF);

    if (payload && payload_len > 0) {
        memcpy(&out[off], payload, payload_len);
        off += payload_len;
    }

    if (trailer && trailer_len > 0) {
        memcpy(&out[off], trailer, trailer_len);
        off += trailer_len;
    }

    return off;
}

size_t mr_build_start(uint8_t *out, size_t max_len,
                     const uint8_t src_mac[6],
                     const uint8_t dst_mac[6],
                     int32_t vlan_tci, uint16_t vlan_ethertype,
                     const uint8_t *vendor_data, size_t vendor_len) {
    return build_base_frame(out, max_len, src_mac, dst_mac, vlan_tci, vlan_ethertype,
                            MR_EAPOL_START, NULL, 0, vendor_data, vendor_len);
}

size_t mr_build_logoff(uint8_t *out, size_t max_len,
                      const uint8_t src_mac[6],
                      const uint8_t dst_mac[6],
                      int32_t vlan_tci, uint16_t vlan_ethertype,
                      const uint8_t *vendor_data, size_t vendor_len) {
    return build_base_frame(out, max_len, src_mac, dst_mac, vlan_tci, vlan_ethertype,
                            MR_EAPOL_LOGOFF, NULL, 0, vendor_data, vendor_len);
}

size_t mr_build_response_identity(uint8_t *out, size_t max_len,
                                 const uint8_t src_mac[6],
                                 const uint8_t dst_mac[6],
                                 int32_t vlan_tci, uint16_t vlan_ethertype,
                                 uint8_t eap_id,
                                 const uint8_t *username, size_t user_len,
                                 const uint8_t *vendor_data, size_t vendor_len) {
    uint8_t eap[128];
    size_t eap_len = 5 + user_len;
    if (eap_len > sizeof(eap)) {
        return 0;
    }

    eap[0] = MR_EAP_CODE_RESPONSE;
    eap[1] = eap_id;
    eap[2] = (uint8_t)((eap_len >> 8) & 0xFF);
    eap[3] = (uint8_t)(eap_len & 0xFF);
    eap[4] = MR_EAP_TYPE_IDENTITY;
    if (username && user_len > 0) {
        memcpy(&eap[5], username, user_len);
    }

    return build_base_frame(out, max_len, src_mac, dst_mac, vlan_tci, vlan_ethertype,
                            MR_EAPOL_EAPPACKET, eap, eap_len, vendor_data, vendor_len);
}

size_t mr_build_response_md5(uint8_t *out, size_t max_len,
                            const uint8_t src_mac[6],
                            const uint8_t dst_mac[6],
                            int32_t vlan_tci, uint16_t vlan_ethertype,
                            uint8_t eap_id,
                            const uint8_t md5_digest[16],
                            const uint8_t *username, size_t user_len,
                            const uint8_t *vendor_data, size_t vendor_len,
                            bool vendor_in_eap) {
    uint8_t eap[1024];
    size_t eap_len = 5 + 1 + 16 + (username ? user_len : 0);
    if (vendor_in_eap) {
        eap_len += vendor_len;
    }
    if (eap_len > sizeof(eap)) {
        return 0;
    }

    eap[0] = MR_EAP_CODE_RESPONSE;
    eap[1] = eap_id;
    eap[2] = (uint8_t)((eap_len >> 8) & 0xFF);
    eap[3] = (uint8_t)(eap_len & 0xFF);
    eap[4] = MR_EAP_TYPE_MD5;
    eap[5] = 16; /* Value-Size */
    memcpy(&eap[6], md5_digest, 16);
    size_t cur = 22;

    if (username && user_len > 0) {
        memcpy(&eap[cur], username, user_len);
        cur += user_len;
    }
    if (vendor_in_eap && vendor_data && vendor_len > 0) {
        memcpy(&eap[cur], vendor_data, vendor_len);
    }

    const uint8_t *out_trailer = vendor_in_eap ? NULL : vendor_data;
    size_t out_trailer_len = vendor_in_eap ? 0 : vendor_len;

    return build_base_frame(out, max_len, src_mac, dst_mac, vlan_tci, vlan_ethertype,
                            MR_EAPOL_EAPPACKET, eap, eap_len, out_trailer, out_trailer_len);
}

size_t mr_build_response_nak(uint8_t *out, size_t max_len,
                            const uint8_t src_mac[6],
                            const uint8_t dst_mac[6],
                            int32_t vlan_tci, uint16_t vlan_ethertype,
                            uint8_t eap_id) {
    uint8_t eap[6];
    eap[0] = MR_EAP_CODE_RESPONSE;
    eap[1] = eap_id;
    eap[2] = 0;
    eap[3] = 6;
    eap[4] = MR_EAP_TYPE_NAK;
    eap[5] = MR_EAP_TYPE_MD5; /* Offer MD5 only */

    return build_base_frame(out, max_len, src_mac, dst_mac, vlan_tci, vlan_ethertype,
                            MR_EAPOL_EAPPACKET, eap, 6, NULL, 0);
}

size_t mr_build_response_notification(uint8_t *out, size_t max_len,
                                     const uint8_t src_mac[6],
                                     const uint8_t dst_mac[6],
                                     int32_t vlan_tci, uint16_t vlan_ethertype,
                                     uint8_t eap_id) {
    uint8_t eap[5];
    eap[0] = MR_EAP_CODE_RESPONSE;
    eap[1] = eap_id;
    eap[2] = 0;
    eap[3] = 5;
    eap[4] = MR_EAP_TYPE_NOTIFICATION;

    return build_base_frame(out, max_len, src_mac, dst_mac, vlan_tci, vlan_ethertype,
                            MR_EAPOL_EAPPACKET, eap, 5, NULL, 0);
}
