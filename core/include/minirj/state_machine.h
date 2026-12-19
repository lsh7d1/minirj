#ifndef MINIRJ_STATE_MACHINE_H
#define MINIRJ_STATE_MACHINE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "minirj/types.h"
#include "minirj/protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MRCore {
    MRConfig          cfg;
    MRState           state;
    uint8_t           dhcp_auth_phase; /* 0, 1, 2 */
    bool              has_server_mac;
    uint8_t           server_mac[MR_MAC_LEN];

    bool              has_last_md5;
    uint8_t           last_md5_id;
    uint8_t           last_md5_challenge[16];

    /* Cached response for duplicate request replay */
    bool              has_cached_resp;
    uint8_t           cached_id;
    uint8_t           cached_type;
    uint8_t           cached_challenge[16];
    uint8_t           cached_resp[MR_FRAME_MAX_SIZE];
    size_t            cached_resp_len;

    /* Hello keepalive */
    bool              hello_enabled;
    MRHelloCodec      hello_codec;
    uint32_t          hello_interval_ms;
    uint64_t          next_hello_ms;

    /* Timers (absolute ms) */
    uint64_t          state_timeout_ms;
    uint64_t          retransmit_timeout_ms;
    uint64_t          address_deadline_ms;
    uint64_t          next_address_poll_ms;
    uint8_t           retry_count;

    /* Network state */
    bool              link_up;
    MRNetworkSnapshot snapshot;
} MRCore;

void mr_core_init(MRCore *core, const MRConfig *cfg, uint64_t now_ms);
void mr_core_step(MRCore *core, const MREvent *event, uint64_t now_ms, MREmitActionFn emit, void *user_ctx);
uint64_t mr_core_get_next_timeout(const MRCore *core);

#ifdef __cplusplus
}
#endif

#endif /* MINIRJ_STATE_MACHINE_H */
