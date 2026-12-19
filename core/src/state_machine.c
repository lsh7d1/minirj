#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "minirj/state_machine.h"
#include "minirj/crypto.h"

static const uint8_t RUIJIE_START_DEST[6] = { 0x01, 0xd0, 0xf8, 0x00, 0x00, 0x03 };

static void change_state(MRCore *core, MRState new_state, MREmitActionFn emit, void *user_ctx) {
    if (core->state != new_state) {
        MRState old = core->state;
        core->state = new_state;
        if (emit) {
            MRAction act;
            act.type = MR_ACT_STATE_CHANGED;
            act.as.state_change.old_state = old;
            act.as.state_change.new_state = new_state;
            emit(user_ctx, &act);
        }
    }
}

static void send_frame_action(const uint8_t *data, size_t len, MREmitActionFn emit, void *user_ctx) {
    if (emit && data && len > 0) {
        MRAction act;
        act.type = MR_ACT_TX_FRAME;
        act.as.tx_frame.data = data;
        act.as.tx_frame.len = len;
        emit(user_ctx, &act);
    }
}

static void send_start_frame(MRCore *core, MREmitActionFn emit, void *user_ctx) {
    uint8_t trailer[MR_FRAME_MAX_SIZE];
    size_t trailer_len = 0;

    bool is_ruijie = (memcmp(core->cfg.start_dest, RUIJIE_START_DEST, 3) == 0);
    if (is_ruijie) {
        trailer_len = mr_encode_legacy_trailer(&core->cfg, &core->snapshot,
                                              core->dhcp_auth_phase, NULL, 0,
                                              trailer, sizeof(trailer));
    }

    uint8_t frame[MR_FRAME_MAX_SIZE];
    size_t frame_len = mr_build_start(frame, sizeof(frame),
                                      core->cfg.mac_addr, core->cfg.start_dest,
                                      core->cfg.vlan_tci, core->cfg.vlan_ethertype,
                                      trailer, trailer_len);
    send_frame_action(frame, frame_len, emit, user_ctx);
}

void mr_core_init(MRCore *core, const MRConfig *cfg, uint64_t now_ms) {
    (void)now_ms;
    if (!core || !cfg) {
        return;
    }
    memset(core, 0, sizeof(*core));
    memcpy(&core->cfg, cfg, sizeof(MRConfig));

    if (core->cfg.start_retry_ms == 0) {
        core->cfg.start_retry_ms = 1500;
    }
    if (core->cfg.request_timeout_ms == 0) {
        core->cfg.request_timeout_ms = 10000;
    }
    if (core->cfg.address_timeout_ms == 0) {
        core->cfg.address_timeout_ms = 44000;
    }
    if (core->cfg.max_retries == 0) {
        core->cfg.max_retries = 3;
    }

    core->state = MR_STATE_DISCONNECTED;
    core->link_up = true;
}

uint64_t mr_core_get_next_timeout(const MRCore *core) {
    if (!core) {
        return (uint64_t)-1;
    }

    uint64_t min_timeout = (uint64_t)-1;

    switch (core->state) {
        case MR_STATE_WAIT_ID_REQ:
            if (core->retransmit_timeout_ms > 0 && core->retransmit_timeout_ms < min_timeout) {
                min_timeout = core->retransmit_timeout_ms;
            }
            if (core->state_timeout_ms > 0 && core->state_timeout_ms < min_timeout) {
                min_timeout = core->state_timeout_ms;
            }
            break;

        case MR_STATE_WAIT_MD5_REQ:
        case MR_STATE_WAIT_RESULT:
            if (core->state_timeout_ms > 0 && core->state_timeout_ms < min_timeout) {
                min_timeout = core->state_timeout_ms;
            }
            break;

        case MR_STATE_WAIT_ADDRESS:
            if (core->address_deadline_ms > 0 && core->address_deadline_ms < min_timeout) {
                min_timeout = core->address_deadline_ms;
            }
            break;

        case MR_STATE_ONLINE:
            if (core->hello_enabled && core->next_hello_ms > 0 && core->next_hello_ms < min_timeout) {
                min_timeout = core->next_hello_ms;
            }
            break;

        default:
            break;
    }

    return min_timeout;
}

static void handle_rx_request(MRCore *core, const MRParsedFrame *parsed, uint64_t now_ms,
                              MREmitActionFn emit, void *user_ctx) {
    if (parsed->eap_type == MR_EAP_TYPE_IDENTITY) {
        if (!core->has_server_mac) {
            memcpy(core->server_mac, parsed->src_mac, 6);
            core->has_server_mac = true;
        }

        /* Check duplicate Identity Request replay */
        if (core->has_cached_resp && core->cached_type == MR_EAP_TYPE_IDENTITY &&
            core->cached_id == parsed->eap_id) {
            send_frame_action(core->cached_resp, core->cached_resp_len, emit, user_ctx);
            return;
        }

        uint8_t trailer[MR_FRAME_MAX_SIZE];
        size_t trailer_len = mr_encode_legacy_trailer(&core->cfg, &core->snapshot,
                                                     core->dhcp_auth_phase, NULL, 0,
                                                     trailer, sizeof(trailer));

        size_t len = mr_build_response_identity(core->cached_resp, sizeof(core->cached_resp),
                                               core->cfg.mac_addr, core->server_mac,
                                               core->cfg.vlan_tci, core->cfg.vlan_ethertype,
                                               parsed->eap_id,
                                               core->cfg.username_gb, core->cfg.username_gb_len,
                                               trailer, trailer_len);
        if (len > 0) {
            core->has_cached_resp = true;
            core->cached_id = parsed->eap_id;
            core->cached_type = MR_EAP_TYPE_IDENTITY;
            core->cached_resp_len = len;
            send_frame_action(core->cached_resp, len, emit, user_ctx);

            change_state(core, MR_STATE_WAIT_MD5_REQ, emit, user_ctx);
            core->retransmit_timeout_ms = 0;
            core->state_timeout_ms = now_ms + core->cfg.request_timeout_ms;
        }
    } else if (parsed->eap_type == MR_EAP_TYPE_MD5) {
        if (core->has_server_mac && memcmp(core->server_mac, parsed->src_mac, 6) != 0) {
            return;
        }
        if (parsed->eap_data_len < 17 || parsed->eap_data[0] != 16) {
            return;
        }

        if (!core->has_server_mac) {
            memcpy(core->server_mac, parsed->src_mac, 6);
            core->has_server_mac = true;
        }

        const uint8_t *challenge = &parsed->eap_data[1];

        /* Check duplicate MD5 Request replay */
        if (core->has_cached_resp && core->cached_type == MR_EAP_TYPE_MD5 &&
            core->cached_id == parsed->eap_id &&
            memcmp(core->cached_challenge, challenge, 16) == 0) {
            send_frame_action(core->cached_resp, core->cached_resp_len, emit, user_ctx);
            return;
        }

        /* Calculate standard EAP-MD5 response digest */
        uint8_t md5_in[128];
        size_t in_len = 1 + core->cfg.password_gb_len + 16;
        if (in_len <= sizeof(md5_in)) {
            md5_in[0] = parsed->eap_id;
            memcpy(&md5_in[1], core->cfg.password_gb, core->cfg.password_gb_len);
            memcpy(&md5_in[1 + core->cfg.password_gb_len], challenge, 16);

            uint8_t digest[16];
            mr_md5(md5_in, in_len, digest);

            uint8_t trailer[MR_FRAME_MAX_SIZE];
            size_t trailer_len = mr_encode_legacy_trailer(&core->cfg, &core->snapshot,
                                                          core->dhcp_auth_phase, challenge, 0,
                                                          trailer, sizeof(trailer));

            size_t len = mr_build_response_md5(core->cached_resp, sizeof(core->cached_resp),
                                               core->cfg.mac_addr, core->server_mac,
                                               core->cfg.vlan_tci, core->cfg.vlan_ethertype,
                                               parsed->eap_id, digest,
                                               core->cfg.username_gb, core->cfg.username_gb_len,
                                               trailer, trailer_len, false);
            if (len > 0) {
                core->has_cached_resp = true;
                core->cached_id = parsed->eap_id;
                core->cached_type = MR_EAP_TYPE_MD5;
                memcpy(core->cached_challenge, challenge, 16);
                core->cached_resp_len = len;

                core->has_last_md5 = true;
                core->last_md5_id = parsed->eap_id;
                memcpy(core->last_md5_challenge, challenge, 16);

                send_frame_action(core->cached_resp, len, emit, user_ctx);

                change_state(core, MR_STATE_WAIT_RESULT, emit, user_ctx);
                core->state_timeout_ms = now_ms + core->cfg.request_timeout_ms;
            }
        }
    } else if (parsed->eap_type == MR_EAP_TYPE_NOTIFICATION) {
        uint8_t resp[64];
        size_t len = mr_build_response_notification(resp, sizeof(resp),
                                                   core->cfg.mac_addr, parsed->src_mac,
                                                   core->cfg.vlan_tci, core->cfg.vlan_ethertype,
                                                   parsed->eap_id);
        send_frame_action(resp, len, emit, user_ctx);
    } else {
        /* Unsupported method, send Nak offering MD5 */
        uint8_t resp[64];
        size_t len = mr_build_response_nak(resp, sizeof(resp),
                                          core->cfg.mac_addr, parsed->src_mac,
                                          core->cfg.vlan_tci, core->cfg.vlan_ethertype,
                                          parsed->eap_id);
        send_frame_action(resp, len, emit, user_ctx);
    }
}

void mr_core_step(MRCore *core, const MREvent *event, uint64_t now_ms, MREmitActionFn emit, void *user_ctx) {
    if (!core || !event) {
        return;
    }

    switch (event->type) {
        case MR_EV_START: {
            if (core->state == MR_STATE_DISCONNECTED || core->state == MR_STATE_FAILED) {
                core->dhcp_auth_phase = core->cfg.dhcp_mode ? 1 : 0;
                core->retry_count = 0;
                core->has_server_mac = false;
                core->has_cached_resp = false;
                core->has_last_md5 = false;
                core->hello_enabled = false;

                change_state(core, MR_STATE_WAIT_ID_REQ, emit, user_ctx);
                send_start_frame(core, emit, user_ctx);

                core->retransmit_timeout_ms = now_ms + core->cfg.start_retry_ms;
                core->state_timeout_ms = now_ms + core->cfg.request_timeout_ms;
            }
            break;
        }

        case MR_EV_STOP: {
            if (core->state == MR_STATE_ONLINE) {
                uint8_t trailer[MR_FRAME_MAX_SIZE];
                size_t trailer_len = mr_encode_legacy_trailer(&core->cfg, &core->snapshot,
                                                             core->dhcp_auth_phase, NULL, 1,
                                                             trailer, sizeof(trailer));
                uint8_t frame[MR_FRAME_MAX_SIZE];
                size_t len = mr_build_logoff(frame, sizeof(frame),
                                            core->cfg.mac_addr,
                                            core->has_server_mac ? core->server_mac : core->cfg.start_dest,
                                            core->cfg.vlan_tci, core->cfg.vlan_ethertype,
                                            trailer, trailer_len);
                send_frame_action(frame, len, emit, user_ctx);
            }
            core->hello_enabled = false;
            core->has_cached_resp = false;
            change_state(core, MR_STATE_DISCONNECTED, emit, user_ctx);
            break;
        }

        case MR_EV_LINK_STATUS: {
            bool was_up = core->link_up;
            core->link_up = event->as.link_up;
            if (was_up && !core->link_up) {
                /* Link went down */
                core->hello_enabled = false;
                core->has_cached_resp = false;
                change_state(core, MR_STATE_DISCONNECTED, emit, user_ctx);
            }
            break;
        }

        case MR_EV_SNAPSHOT_UPDATE: {
            memcpy(&core->snapshot, &event->as.snapshot, sizeof(MRNetworkSnapshot));
            if (core->state == MR_STATE_WAIT_ADDRESS && core->snapshot.is_ready && now_ms < core->address_deadline_ms) {
                /* Phase 1 completed, Address acquired! Advance to Phase 2 */
                core->dhcp_auth_phase = 2;
                core->has_cached_resp = false;
                core->has_last_md5 = false;

                change_state(core, MR_STATE_WAIT_ID_REQ, emit, user_ctx);
                send_start_frame(core, emit, user_ctx);

                core->retransmit_timeout_ms = now_ms + core->cfg.start_retry_ms;
                core->state_timeout_ms = now_ms + core->cfg.request_timeout_ms;
            }
            break;
        }

        case MR_EV_RANDOM_SEED: {
            if (core->hello_enabled) {
                core->hello_codec.sequence = event->as.random_seed % 0x1001 + 0x1001;
            }
            break;
        }

        case MR_EV_RX_FRAME: {
            if (!core->link_up) {
                return;
            }
            MRParsedFrame parsed;
            if (!mr_parse_frame(event->as.rx_frame.data, event->as.rx_frame.len, &parsed)) {
                return;
            }

            /* Destination MAC must match our MAC or Multicast */
            if (memcmp(parsed.dst_mac, core->cfg.mac_addr, 6) != 0 &&
                parsed.dst_mac[0] != 0x01) {
                return;
            }

            /* VLAN tag matching (masking 802.1p PCP priority bits to compare 12-bit VID) */
            if (core->cfg.vlan_tci < 0) {
                if (parsed.vlan_tci >= 0) {
                    return;
                }
            } else {
                if (parsed.vlan_tci < 0 ||
                    ((parsed.vlan_tci & 0x0FFF) != (core->cfg.vlan_tci & 0x0FFF))) {
                    return;
                }
            }

            if (!parsed.is_eap) {
                return;
            }

            if (parsed.eap_code == MR_EAP_CODE_REQUEST) {
                if (core->state == MR_STATE_WAIT_ADDRESS || core->state == MR_STATE_DISCONNECTED ||
                    core->state == MR_STATE_FAILED ||
                    (core->has_server_mac && memcmp(parsed.src_mac, core->server_mac, 6) != 0)) {
                    return;
                }
                handle_rx_request(core, &parsed, now_ms, emit, user_ctx);
            } else if (parsed.eap_code == MR_EAP_CODE_SUCCESS) {
                if (core->state != MR_STATE_WAIT_RESULT) {
                    return;
                }
                if (core->has_server_mac && memcmp(parsed.src_mac, core->server_mac, 6) != 0) {
                    return;
                }
                if (core->has_last_md5 && parsed.eap_id != core->last_md5_id) {
                    return;
                }

                MRHelloConfig hcfg;
                memset(&hcfg, 0, sizeof(hcfg));
                if (parsed.eap_data_len && !mr_parse_server_private_properties(
                        parsed.eap_data, parsed.eap_data_len, &hcfg, NULL, 0)) {
                    return;
                }
                core->has_last_md5 = false;
                core->has_cached_resp = false;

                if (core->dhcp_auth_phase == 1 && core->cfg.dhcp_mode) {
                    /* Phase 1 Success */
                    change_state(core, MR_STATE_WAIT_ADDRESS, emit, user_ctx);
                    core->address_deadline_ms = now_ms + core->cfg.address_timeout_ms;
                    core->next_address_poll_ms = now_ms;

                    if (emit) {
                        MRAction act;
                        act.type = MR_ACT_START_DHCP;
                        emit(user_ctx, &act);
                    }
                } else {
                    /* Phase 2 Success or Non-DHCP Success -> ONLINE */
                    change_state(core, MR_STATE_ONLINE, emit, user_ctx);
                    if (hcfg.present && !hcfg.enabled) {
                        core->hello_enabled = false;
                    }
                    if (hcfg.enabled) {
                        if (!hcfg.interval_ms && core->hello_enabled) {
                            hcfg.interval_ms = core->hello_interval_ms;
                        }
                        uint32_t init_seq = core->hello_enabled ? core->hello_codec.sequence :
                            (uint32_t)now_ms % 0x1001U + 0x1001U;
                        mr_hello_init(&core->hello_codec, core->cfg.mac_addr, core->server_mac,
                                     init_seq, hcfg.offset);
                        core->hello_enabled = hcfg.interval_ms > 0;
                        core->hello_interval_ms = hcfg.interval_ms;
                        core->next_hello_ms = now_ms + core->hello_interval_ms;

                        /* Emit initial Hello frame */
                        uint8_t hframe[64];
                        size_t hlen = mr_hello_build_frame(&core->hello_codec, hframe, sizeof(hframe),
                                                          core->cfg.vlan_tci, core->cfg.vlan_ethertype);
                        send_frame_action(hframe, hlen, emit, user_ctx);
                    }
                }
            } else if (parsed.eap_code == MR_EAP_CODE_FAILURE) {
                if (core->has_server_mac && memcmp(parsed.src_mac, core->server_mac, 6) != 0) {
                    return;
                }
                bool online_term = (core->state == MR_STATE_ONLINE);
                bool matching_exchange = (core->has_last_md5 && parsed.eap_id == core->last_md5_id);
                if (!online_term && !matching_exchange) {
                    return;
                }
                core->hello_enabled = false;
                change_state(core, MR_STATE_FAILED, emit, user_ctx);
            }
            break;
        }

        case MR_EV_TICK: {
            if (core->state == MR_STATE_WAIT_ID_REQ) {
                if (core->retransmit_timeout_ms > 0 && now_ms >= core->retransmit_timeout_ms) {
                    send_start_frame(core, emit, user_ctx);
                    core->retransmit_timeout_ms = now_ms + core->cfg.start_retry_ms;
                }
                if (core->state_timeout_ms > 0 && now_ms >= core->state_timeout_ms) {
                    if (core->retry_count < core->cfg.max_retries) {
                        core->retry_count++;
                        send_start_frame(core, emit, user_ctx);
                        core->retransmit_timeout_ms = now_ms + core->cfg.start_retry_ms;
                        core->state_timeout_ms = now_ms + core->cfg.request_timeout_ms;
                    } else {
                        change_state(core, MR_STATE_FAILED, emit, user_ctx);
                    }
                }
            } else if (core->state == MR_STATE_WAIT_MD5_REQ || core->state == MR_STATE_WAIT_RESULT) {
                if (core->state_timeout_ms > 0 && now_ms >= core->state_timeout_ms) {
                    if (core->retry_count < core->cfg.max_retries) {
                        core->retry_count++;
                        core->state_timeout_ms = now_ms + core->cfg.request_timeout_ms;
                    } else {
                        change_state(core, MR_STATE_FAILED, emit, user_ctx);
                    }
                }
            } else if (core->state == MR_STATE_WAIT_ADDRESS) {
                if (core->address_deadline_ms > 0 && now_ms >= core->address_deadline_ms) {
                    change_state(core, MR_STATE_FAILED, emit, user_ctx);
                }
            } else if (core->state == MR_STATE_ONLINE && core->hello_enabled && now_ms >= core->next_hello_ms) {
                uint8_t hframe[64];
                size_t hlen = mr_hello_build_frame(&core->hello_codec, hframe, sizeof(hframe),
                                                  core->cfg.vlan_tci, core->cfg.vlan_ethertype);
                send_frame_action(hframe, hlen, emit, user_ctx);
                core->next_hello_ms = now_ms + core->hello_interval_ms;
            }
            break;
        }

        default:
            break;
    }
}
