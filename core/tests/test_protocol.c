#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "minirj/protocol.h"

void test_protocol_all(void) {
    printf("[*] Running Protocol Tests...\n");

    /* 1. Ruijie Hello Codec tests against controlled GDB Oracle (tests/test_hello.py) */
    {
        uint8_t plain[27];
        for (size_t i = 0; i < 27; i++) {
            plain[i] = (uint8_t)i;
        }

        const uint8_t oracle_encoded[27] = {
            0xff, 0x7f, 0xbf, 0x3f, 0xdf, 0x5f, 0x9f, 0x1f,
            0xef, 0x6f, 0xaf, 0x2f, 0xcf, 0x4f, 0x8f, 0x0f,
            0xf7, 0x77, 0xb7, 0x37, 0xd7, 0x57, 0x97, 0x17,
            0xe7, 0x67, 0xa7
        };

        uint8_t encoded[27];
        mr_hello_codec_transform(plain, encoded, 27);
        assert(memcmp(encoded, oracle_encoded, 27) == 0);

        uint8_t decoded[27];
        mr_hello_codec_transform(encoded, decoded, 27);
        assert(memcmp(decoded, plain, 27) == 0);

        /* Hello frame build test against GDB Oracle */
        const uint8_t src[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
        const uint8_t dst[6] = { 0x01, 0xd0, 0xf8, 0x00, 0x00, 0x03 };
        const uint8_t hello_oracle_frame[45] = {
            0x01, 0xd0, 0xf8, 0x00, 0x00, 0x03, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x88, 0x8e, 0x01, 0xbf, 0x00, 0x1e,
            0xff, 0xff, 0x37, 0x77, 0x7f, 0x9f, 0x77, 0xbb, 0x33, 0x5d, 0xff, 0xff, 0x37, 0x77, 0x7f, 0x9f, 0x7f, 0xbf,
            0x3f, 0x5f, 0xff, 0xff, 0x37, 0x77, 0x7f, 0x3f, 0xff
        };

        MRHelloCodec codec;
        mr_hello_init(&codec, src, dst, 0x01020304, 0x10203040);
        uint8_t frame[64];
        size_t frame_len = mr_hello_build_frame(&codec, frame, sizeof(frame), -1, 0x8100);
        assert(frame_len == 45);
        assert(memcmp(frame, hello_oracle_frame, 45) == 0);
        assert(codec.sequence == 0x01020305);
        assert(codec.history_index == 1);
    }

    /* 2. EAPOL Parsing tests */
    {
        /* Construct a synthetic untagged EAP-Request/Identity frame */
        uint8_t raw[32] = {
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, /* dst */
            0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, /* src */
            0x88, 0x8e,                         /* 802.1X */
            0x01, 0x00, 0x00, 0x09,             /* version 1, EAP packet, len 9 */
            0x01, 0x05, 0x00, 0x09,             /* code Request, ID 5, len 9 */
            0x01,                               /* type Identity */
            'w', 'o', 'r', 'k'                  /* data */
        };
        MRParsedFrame parsed;
        bool ok = mr_parse_frame(raw, sizeof(raw), &parsed);
        assert(ok);
        assert(parsed.valid);
        assert(parsed.vlan_tci == -1);
        assert(parsed.eapol_type == MR_EAPOL_EAPPACKET);
        assert(parsed.is_eap);
        assert(parsed.eap_code == MR_EAP_CODE_REQUEST);
        assert(parsed.eap_id == 5);
        assert(parsed.eap_type == MR_EAP_TYPE_IDENTITY);
        assert(parsed.eap_data_len == 4);
        assert(memcmp(parsed.eap_data, "work", 4) == 0);

        /* Tagged VLAN frame */
        uint8_t tagged[36] = {
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0x81, 0x00, 0x00, 0x64,             /* VLAN 100 */
            0x88, 0x8e,
            0x01, 0x00, 0x00, 0x09,
            0x01, 0x05, 0x00, 0x09,
            0x01,
            'w', 'o', 'r', 'k'
        };
        ok = mr_parse_frame(tagged, sizeof(tagged), &parsed);
        assert(ok);
        assert(parsed.vlan_tci == 100);
        assert(parsed.vlan_ethertype == 0x8100);
        assert(parsed.is_eap);
    }

    /* 3. EAPOL Building tests */
    {
        const uint8_t src[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
        const uint8_t dst[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x03 };
        uint8_t out[128];

        /* Build standard EAPOL-Start */
        size_t len = mr_build_start(out, sizeof(out), src, dst, -1, 0x8100, NULL, 0);
        assert(len == 18);
        assert(out[12] == 0x88 && out[13] == 0x8e);
        assert(out[14] == 1 && out[15] == MR_EAPOL_START && out[16] == 0 && out[17] == 0);

        /* Build Identity Response */
        const uint8_t user[] = "testuser";
        len = mr_build_response_identity(out, sizeof(out), src, dst, -1, 0x8100, 3, user, 8, NULL, 0);
        assert(len == 14 + 4 + 5 + 8); /* 31 bytes */
        assert(out[15] == MR_EAPOL_EAPPACKET);
        assert(out[18] == MR_EAP_CODE_RESPONSE);
        assert(out[19] == 3); /* id */
        assert(out[22] == MR_EAP_TYPE_IDENTITY);
        assert(memcmp(&out[23], "testuser", 8) == 0);
    }

    /* 4. Legacy Trailer encoding tests */
    {
        MRConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        memcpy(cfg.mac_addr, "\x00\x11\x22\x33\x44\x55", 6);
        cfg.dhcp_mode = 1;
        memcpy(cfg.client_version, "\x06\x54\x00\x00", 4);
        strcpy(cfg.client_ver, "RG_SU_For_Windows 6.84");
        memcpy(cfg.username_gb, "testuser", 8);
        cfg.username_gb_len = 8;
        memcpy(cfg.password_gb, "testpass", 8);
        cfg.password_gb_len = 8;

        MRNetworkSnapshot snap;
        memset(&snap, 0, sizeof(snap));
        /* Set residual IP to test Phase 1 zeroing vs Phase 2 preservation */
        snap.ip[0] = 192; snap.ip[1] = 168; snap.ip[2] = 1; snap.ip[3] = 100;
        snap.netmask[0] = 255; snap.netmask[1] = 255; snap.netmask[2] = 255; snap.netmask[3] = 0;
        snap.gateway[0] = 192; snap.gateway[1] = 168; snap.gateway[2] = 1; snap.gateway[3] = 1;

        uint8_t trailer[1024];
        /* Phase 1 in DHCP mode: residual IP MUST be zeroed out */
        size_t trailer_len = mr_encode_legacy_trailer(&cfg, &snap, 1, NULL, 0, trailer, sizeof(trailer));
        assert(trailer_len > 500);
        /* Check magic offsets from test_legacy_tx:
           tail[23:27] == 00001311, tail[59:63] == 06540000, tail[64:68] == 00001311 */
        assert(memcmp(&trailer[23], "\x00\x00\x13\x11", 4) == 0);
        assert(memcmp(&trailer[59], "\x06\x54\x00\x00", 4) == 0);
        assert(memcmp(&trailer[64], "\x00\x00\x13\x11", 4) == 0);
        /* In Phase 1, prefix[5..8] is 0.0.0.0, so encoded byte is rev8(0)^0xFF == 0xFF */
        assert(trailer[5] == 0xFF && trailer[6] == 0xFF && trailer[7] == 0xFF && trailer[8] == 0xFF);

        /* Phase 2 in DHCP mode: real IP must be preserved */
        uint8_t trailer_p2[1024];
        size_t trailer_p2_len = mr_encode_legacy_trailer(&cfg, &snap, 2, NULL, 0, trailer_p2, sizeof(trailer_p2));
        assert(trailer_p2_len > 500);
        /* In Phase 2, prefix[5] is 192 (0xC0), encoded byte is rev8(0xC0)^0xFF == 0xFC */
        assert(trailer_p2[5] == 0xFC);
    }

    /* 5. Server private property parsing & defensive initialization */
    {
        /* Short / invalid data must safely initialize hello_cfg to disabled */
        MRHelloConfig hcfg;
        hcfg.enabled = true;
        hcfg.interval_ms = 9999;
        assert(!mr_parse_server_private_properties(NULL, 0, &hcfg, NULL, 0));
        assert(hcfg.enabled == false && hcfg.interval_ms == 0);

        uint8_t short_data[5] = {0x00, 0x00, 0x13, 0x11, 0x00};
        hcfg.enabled = true;
        assert(!mr_parse_server_private_properties(short_data, sizeof(short_data), &hcfg, NULL, 0));
        assert(hcfg.enabled == false);

        /* Valid private wire with hello block */
        uint8_t wire[144];
        memset(wire, 0, sizeof(wire));
        memcpy(&wire[0], "\x00\x00\x13\x11", 4);
        wire[4] = 0; wire[5] = 0; /* msg_len = 0 */
        memcpy(&wire[6], "\x00\x00\x13\x11", 4);
        wire[6 + 110] = 0; /* count = 0 at offset 116 */
        /* Flags (12 bytes at 117) */
        memcpy(&wire[117], "\x00\x00\x13\x11\x01\x00\x00\x00\x13\x11\x01\x00", 12);
        /* Hello block (15 bytes at 129) */
        uint8_t plain[15] = {
            0x00, 0x00, 0x13, 0x11, 0x0A, 0x01,
            0x11, 0x22, 0x33, 0x44,
            0x00, 0x00, 0x00, 0x1E, /* 30 seconds */
            0x00
        };
        uint8_t enc[15];
        mr_hello_codec_transform(plain, enc, 15);
        memcpy(&wire[129], enc, 15);

        char msg[64];
        assert(mr_parse_server_private_properties(wire, sizeof(wire), &hcfg, msg, sizeof(msg)));
        assert(hcfg.enabled == true);
        assert(hcfg.interval_ms == 30000);
        assert(hcfg.offset == 0x11223344);
    }

    printf("[+] All Protocol Tests Passed!\n");
}
