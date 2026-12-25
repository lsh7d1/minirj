#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "minirj/state_machine.h"

typedef struct {
    size_t tx_count;
    uint8_t last_tx_frame[MR_FRAME_MAX_SIZE];
    size_t last_tx_len;
    size_t state_change_count;
    MRState last_old_state;
    MRState last_new_state;
    size_t start_dhcp_count;
} TestContext;

static void test_emit_fn(void *user_ctx, const MRAction *action) {
    TestContext *ctx = (TestContext *)user_ctx;
    if (!ctx || !action) {
        return;
    }

    switch (action->type) {
        case MR_ACT_TX_FRAME:
            ctx->tx_count++;
            ctx->last_tx_len = action->as.tx_frame.len;
            if (ctx->last_tx_len <= sizeof(ctx->last_tx_frame)) {
                memcpy(ctx->last_tx_frame, action->as.tx_frame.data, ctx->last_tx_len);
            }
            break;

        case MR_ACT_STATE_CHANGED:
            ctx->state_change_count++;
            ctx->last_old_state = action->as.state_change.old_state;
            ctx->last_new_state = action->as.state_change.new_state;
            break;

        case MR_ACT_START_DHCP:
            ctx->start_dhcp_count++;
            break;

        default:
            break;
    }
}

void test_state_machine_all(void) {
    printf("[*] Running State Machine Tests...\n");

    MRConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.mac_addr, "\x00\x11\x22\x33\x44\x55", 6);
    memcpy(cfg.start_dest, "\x01\xd0\xf8\x00\x00\x03", 6);
    cfg.vlan_tci = -1;
    cfg.vlan_ethertype = 0x8100;
    memcpy(cfg.username_gb, "student", 7);
    cfg.username_gb_len = 7;
    memcpy(cfg.password_gb, "secret", 6);
    cfg.password_gb_len = 6;
    strcpy(cfg.client_ver, "RG_SU_For_Windows 6.84");
    memcpy(cfg.client_version, "\x06\x54\x00\x00", 4);
    cfg.dhcp_mode = 1;

    TestContext ctx;
    memset(&ctx, 0, sizeof(ctx));

    MRCore core;
    uint64_t now_ms = 1000;
    mr_core_init(&core, &cfg, now_ms);
    assert(core.state == MR_STATE_DISCONNECTED);

    /* 1. Send START */
    MREvent ev;
    ev.type = MR_EV_START;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);

    assert(core.state == MR_STATE_WAIT_ID_REQ);
    assert(ctx.tx_count == 1);
    assert(ctx.last_tx_len > 500); /* Start frame with legacy trailer */

    /* 2. Server sends EAP-Request/Identity */
    const uint8_t srv_mac[6] = { 0x00, 0xd0, 0xf8, 0x11, 0x22, 0x33 };
    uint8_t id_req[32];
    memcpy(&id_req[0], cfg.mac_addr, 6);
    memcpy(&id_req[6], srv_mac, 6);
    id_req[12] = 0x88; id_req[13] = 0x8e;
    id_req[14] = 1; id_req[15] = MR_EAPOL_EAPPACKET;
    id_req[16] = 0; id_req[17] = 5;
    id_req[18] = MR_EAP_CODE_REQUEST;
    id_req[19] = 1; /* id 1 */
    id_req[20] = 0; id_req[21] = 5;
    id_req[22] = MR_EAP_TYPE_IDENTITY;

    ev.type = MR_EV_RX_FRAME;
    ev.as.rx_frame.data = id_req;
    ev.as.rx_frame.len = 23;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);

    assert(core.state == MR_STATE_WAIT_MD5_REQ);
    assert(ctx.tx_count == 2); /* Identity Response sent */

    /* 3. Duplicate Identity request replay test */
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);
    assert(core.state == MR_STATE_WAIT_MD5_REQ);
    assert(ctx.tx_count == 3); /* Cached Identity response retransmitted */

    /* 4. Server sends EAP-Request/MD5 */
    uint8_t md5_req[64];
    memcpy(&md5_req[0], cfg.mac_addr, 6);
    memcpy(&md5_req[6], srv_mac, 6);
    md5_req[12] = 0x88; md5_req[13] = 0x8e;
    md5_req[14] = 1; md5_req[15] = MR_EAPOL_EAPPACKET;
    md5_req[16] = 0; md5_req[17] = 22;
    md5_req[18] = MR_EAP_CODE_REQUEST;
    md5_req[19] = 2; /* id 2 */
    md5_req[20] = 0; md5_req[21] = 22;
    md5_req[22] = MR_EAP_TYPE_MD5;
    md5_req[23] = 16; /* Value size */
    for (size_t i = 0; i < 16; i++) {
        md5_req[24 + i] = (uint8_t)i;
    }

    ev.type = MR_EV_RX_FRAME;
    ev.as.rx_frame.data = md5_req;
    ev.as.rx_frame.len = 40;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);

    assert(core.state == MR_STATE_WAIT_RESULT);
    assert(ctx.tx_count == 4); /* MD5 response sent */

    /* 5. Server sends EAP-Success (Phase 1 completion) */
    uint8_t success_frame[32];
    memcpy(&success_frame[0], cfg.mac_addr, 6);
    memcpy(&success_frame[6], srv_mac, 6);
    success_frame[12] = 0x88; success_frame[13] = 0x8e;
    success_frame[14] = 1; success_frame[15] = MR_EAPOL_EAPPACKET;
    success_frame[16] = 0; success_frame[17] = 4;
    success_frame[18] = MR_EAP_CODE_SUCCESS;
    success_frame[19] = 2; /* id matching last MD5 */
    success_frame[20] = 0; success_frame[21] = 4;

    ev.type = MR_EV_RX_FRAME;
    ev.as.rx_frame.data = success_frame;
    ev.as.rx_frame.len = 22;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);

    assert(core.state == MR_STATE_WAIT_ADDRESS);
    assert(ctx.start_dhcp_count == 1); /* Prompted shell to run DHCP */

    /* 6. Shell acquires IP and injects Snapshot update */
    MRNetworkSnapshot snap;
    memset(&snap, 0, sizeof(snap));
    snap.ip[0] = 192; snap.ip[1] = 168; snap.ip[2] = 1; snap.ip[3] = 100;
    snap.netmask[0] = 255; snap.netmask[1] = 255; snap.netmask[2] = 255; snap.netmask[3] = 0;
    snap.gateway[0] = 192; snap.gateway[1] = 168; snap.gateway[2] = 1; snap.gateway[3] = 1;
    snap.dns[0] = 8; snap.dns[1] = 8; snap.dns[2] = 8; snap.dns[3] = 8;
    snap.is_ready = true;

    ev.type = MR_EV_SNAPSHOT_UPDATE;
    ev.as.snapshot = snap;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);

    assert(core.state == MR_STATE_WAIT_ID_REQ);
    assert(core.dhcp_auth_phase == 2);
    assert(ctx.tx_count == 5); /* Phase 2 Start frame sent */

    /* 7. Phase 2: Identity -> MD5 -> Success with Hello keepalive */
    /* Identity Req */
    id_req[19] = 3;
    ev.type = MR_EV_RX_FRAME;
    ev.as.rx_frame.data = id_req;
    ev.as.rx_frame.len = 23;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);
    assert(core.state == MR_STATE_WAIT_MD5_REQ);

    /* MD5 Req */
    md5_req[19] = 4;
    ev.as.rx_frame.data = md5_req;
    ev.as.rx_frame.len = 40;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);
    assert(core.state == MR_STATE_WAIT_RESULT);

    /* Success with Hello properties */
    /* Magic 00 00 13 11 + msg_len 0 + fixed block + flags + Hello block (15 bytes) */
    uint8_t p2_success[256];
    memcpy(&p2_success[0], cfg.mac_addr, 6);
    memcpy(&p2_success[6], srv_mac, 6);
    p2_success[12] = 0x88; p2_success[13] = 0x8e;
    p2_success[14] = 1; p2_success[15] = MR_EAPOL_EAPPACKET;
    p2_success[18] = MR_EAP_CODE_SUCCESS;
    p2_success[19] = 4; /* id 4 */
    p2_success[20] = 0; p2_success[21] = 4;

    /* Private properties follow the four-byte EAP-Success inside EAPOL. */
    size_t toff = 22;
    memcpy(&p2_success[toff], "\x00\x00\x13\x11", 4); toff += 4;
    p2_success[toff++] = 0; p2_success[toff++] = 0; /* msg_len = 0 */
    /* fixed block: 111 bytes (0x6F), ends at msg_len + 0x75 */
    memset(&p2_success[toff], 0, 111);
    memcpy(&p2_success[toff], "\x00\x00\x13\x11", 4);
    p2_success[toff + 110] = 0; /* 0 records at offset msg_len + 0x74 (116) */
    toff += 111;
    /* flags: 12 bytes */
    memcpy(&p2_success[toff], "\x00\x00\x13\x11\x01\x00", 6); toff += 6;
    memcpy(&p2_success[toff], "\x00\x00\x13\x11\x01\x00", 6); toff += 6;
    /* Hello raw block: 15 bytes */
    /* Plain: 00 00 13 11 0A 01 (enabled) offset(4: 0x12345678) seconds(4: 30s) trailer(1) */
    uint8_t plain_hello[15] = {
        0x00, 0x00, 0x13, 0x11, 0x0A, 0x01,
        0x12, 0x34, 0x56, 0x78,
        0x00, 0x00, 0x00, 0x1e, /* 30 seconds = 30000 ms */
        0x00
    };
    uint8_t enc_hello[15];
    mr_hello_codec_transform(plain_hello, enc_hello, 15);
    memcpy(&p2_success[toff], enc_hello, 15);
    toff += 15;

    size_t eapol_body_len = toff - 18;
    p2_success[16] = (uint8_t)(eapol_body_len >> 8);
    p2_success[17] = (uint8_t)eapol_body_len;

    ev.as.rx_frame.data = p2_success;
    ev.as.rx_frame.len = toff;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);

    assert(core.state == MR_STATE_ONLINE);
    assert(core.hello_enabled == true);
    assert(core.hello_interval_ms == 30000);

    /* 8. Advance clock by 30s and tick Hello */
    now_ms += 30000;
    ev.type = MR_EV_TICK;
    size_t prev_tx = ctx.tx_count;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);
    assert(ctx.tx_count == prev_tx + 1); /* Periodic Hello sent! */
    assert(ctx.last_tx_len == 45); /* Exact 45-byte Hello frame */

    /* 9. Test spoofed failure rejection while ONLINE */
    {
        uint8_t spoof_fail[32];
        const uint8_t rogue_mac[6] = {0x00, 0x99, 0x88, 0x77, 0x66, 0x55};
        memcpy(&spoof_fail[0], cfg.mac_addr, 6);
        memcpy(&spoof_fail[6], rogue_mac, 6);
        spoof_fail[12] = 0x88; spoof_fail[13] = 0x8e;
        spoof_fail[14] = 1; spoof_fail[15] = MR_EAPOL_EAPPACKET;
        spoof_fail[16] = 0; spoof_fail[17] = 4;
        spoof_fail[18] = MR_EAP_CODE_FAILURE;
        spoof_fail[19] = 99;
        spoof_fail[20] = 0; spoof_fail[21] = 4;

        ev.type = MR_EV_RX_FRAME;
        ev.as.rx_frame.data = spoof_fail;
        ev.as.rx_frame.len = 22;
        mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);
        assert(core.state == MR_STATE_ONLINE); /* Still ONLINE, rogue failure dropped! */
    }

    /* 10. STOP event (Logoff) */
    ev.type = MR_EV_STOP;
    mr_core_step(&core, &ev, now_ms, test_emit_fn, &ctx);
    assert(core.state == MR_STATE_DISCONNECTED);
    assert(ctx.tx_count == prev_tx + 2); /* Logoff frame sent! */

    /* 11. Test VLAN PCP priority masking (802.1p) */
    {
        MRConfig vcfg;
        memset(&vcfg, 0, sizeof(vcfg));
        memcpy(vcfg.mac_addr, "\x00\x11\x22\x33\x44\x55", 6);
        memcpy(vcfg.start_dest, "\x01\xd0\xf8\x00\x00\x03", 6);
        vcfg.vlan_tci = 100; /* VID 100 */
        vcfg.vlan_ethertype = 0x8100;

        MRCore vcore;
        mr_core_init(&vcore, &vcfg, now_ms);
        MREvent v_ev;
        v_ev.type = MR_EV_START;
        mr_core_step(&vcore, &v_ev, now_ms, test_emit_fn, &ctx);
        assert(vcore.state == MR_STATE_WAIT_ID_REQ);

        /* Frame with PCP=6 (0xC000) and VID=100 (0x0064) -> TCI = 0xC064 */
        uint8_t tagged_req[64];
        memcpy(&tagged_req[0], vcfg.mac_addr, 6);
        memcpy(&tagged_req[6], srv_mac, 6);
        tagged_req[12] = 0x81; tagged_req[13] = 0x00; /* 802.1Q */
        tagged_req[14] = 0xC0; tagged_req[15] = 0x64; /* PCP=6, VID=100 */
        tagged_req[16] = 0x88; tagged_req[17] = 0x8e; /* EAPOL */
        tagged_req[18] = 1; tagged_req[19] = MR_EAPOL_EAPPACKET;
        tagged_req[20] = 0; tagged_req[21] = 5;
        tagged_req[22] = MR_EAP_CODE_REQUEST;
        tagged_req[23] = 1;
        tagged_req[24] = 0; tagged_req[25] = 5;
        tagged_req[26] = MR_EAP_TYPE_IDENTITY;

        v_ev.type = MR_EV_RX_FRAME;
        v_ev.as.rx_frame.data = tagged_req;
        v_ev.as.rx_frame.len = 27;
        mr_core_step(&vcore, &v_ev, now_ms, test_emit_fn, &ctx);
        assert(vcore.state == MR_STATE_WAIT_MD5_REQ); /* Accepted despite PCP=6! */

        /* Frame with VID=101 -> must be dropped */
        tagged_req[15] = 0x65; /* VID=101 */
        mr_core_step(&vcore, &v_ev, now_ms, test_emit_fn, &ctx);
        assert(vcore.state == MR_STATE_WAIT_MD5_REQ); /* Did not change */
    }

    printf("[+] All State Machine Tests Passed!\n");
}
