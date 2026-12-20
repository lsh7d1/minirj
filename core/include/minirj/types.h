#ifndef MINIRJ_TYPES_H
#define MINIRJ_TYPES_H

#if !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "MiniRJ supports little-endian targets only"
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define MR_FRAME_MAX_SIZE  1518
#define MR_MAC_LEN         6

typedef struct {
    const uint8_t *p;
    size_t n;
} MRBytes;

typedef enum {
    MR_STATE_DISCONNECTED = 0,
    MR_STATE_SEND_START,
    MR_STATE_WAIT_ID_REQ,
    MR_STATE_WAIT_MD5_REQ,
    MR_STATE_WAIT_RESULT,
    MR_STATE_WAIT_ADDRESS,
    MR_STATE_ONLINE,
    MR_STATE_FAILED
} MRState;

typedef struct {
    uint8_t ip[4];
    uint8_t netmask[4];
    uint8_t gateway[4];
    uint8_t dns[4];
    uint8_t alternate_dns[32];
    size_t  alternate_dns_len;
    bool    is_ready;
} MRNetworkSnapshot;

typedef enum {
    MR_EV_START = 1,
    MR_EV_STOP,
    MR_EV_TICK,
    MR_EV_RX_FRAME,
    MR_EV_LINK_STATUS,
    MR_EV_SNAPSHOT_UPDATE,
    MR_EV_RANDOM_SEED
} MREventType;

typedef struct {
    MREventType type;
    union {
        struct {
            const uint8_t *data;
            size_t len;
        } rx_frame;
        bool link_up;
        MRNetworkSnapshot snapshot;
        uint32_t random_seed;
    } as;
} MREvent;

typedef enum {
    MR_ACT_TX_FRAME = 1,
    MR_ACT_START_DHCP,
    MR_ACT_STATE_CHANGED,
    MR_ACT_LOG
} MRActionType;

typedef struct {
    MRActionType type;
    union {
        struct {
            const uint8_t *data;
            size_t len;
        } tx_frame;
        struct {
            MRState old_state;
            MRState new_state;
        } state_change;
        struct {
            const char *msg;
        } log;
    } as;
} MRAction;

typedef void (*MREmitActionFn)(void *user_ctx, const MRAction *action);

typedef struct {
    uint8_t  mac_addr[MR_MAC_LEN];
    uint8_t  start_dest[MR_MAC_LEN];
    int32_t  vlan_tci;         /* -1 for untagged, or 0..4095 */
    uint16_t vlan_ethertype;   /* 0x8100 or 0x88A8 */
    uint8_t  username_gb[64];
    size_t   username_gb_len;
    uint8_t  password_gb[64];
    size_t   password_gb_len;
    uint8_t  service_name_gb[32];
    size_t   service_name_gb_len;
    char     client_ver[64];   /* ASCII e.g. "RG_SU_For_Windows 6.84" */
    uint8_t  client_version[4];/* e.g. {6, 84, 0, 0} */
    uint8_t  dhcp_mode;        /* 0 or 1 */
    uint8_t  max_retries;      /* default 3 */
    uint32_t start_retry_ms;   /* default 1500 */
    uint32_t request_timeout_ms;/* default 10000 */
    uint32_t address_timeout_ms;/* default 44000 */
} MRConfig;

#endif /* MINIRJ_TYPES_H */
