#pragma once
#include "conntrack.h"
#include <stdint.h>

/* ---- TCP flag classes (priority order: first match wins) ---- */
enum tcp_flag_class {
    TCP_F_RST    = 0,
    TCP_F_SYNACK = 1,
    TCP_F_SYN    = 2,
    TCP_F_FIN    = 3,
    TCP_F_ACK    = 4,
    TCP_F_NONE   = 5,
};

/* ---- TCP connection states ---- */
enum tcp_state {
    TCP_SYN_SENT    = 0,
    TCP_SYN_RECV    = 1,
    TCP_ESTABLISHED = 2,
    TCP_FIN_WAIT    = 3,
    TCP_LAST_ACK    = 4,
    TCP_TIME_WAIT   = 5,
    TCP_CLOSE       = 6,
    TCP_STATE_MAX   = 7,
};

int              tcp_classify_flags(uint8_t flags);
const char      *tcp_state_name(enum tcp_state s);
uint64_t         tcp_timeout_ms(enum tcp_state s);
void             tcp_set_est_timeout(uint32_t secs);

void tcp_init(struct conn *c, const struct pkt_info *pi, uint64_t now);

/* Returns 1 if state changed (caller should emit [UPDATE]). */
int  tcp_update(struct conn *c, int dir, const struct pkt_info *pi, uint64_t now);
