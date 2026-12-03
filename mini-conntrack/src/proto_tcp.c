#include "proto_tcp.h"
#include "stats.h"
#include <string.h>

static uint32_t g_est_timeout_secs = 432000;

void tcp_set_est_timeout(uint32_t secs)
{
    g_est_timeout_secs = secs;
}

int tcp_classify_flags(uint8_t flags)
{
    if (flags & 0x04) return TCP_F_RST;
    if ((flags & 0x12) == 0x12) return TCP_F_SYNACK;  /* SYN+ACK */
    if (flags & 0x02) return TCP_F_SYN;
    if (flags & 0x01) return TCP_F_FIN;
    if (flags & 0x10) return TCP_F_ACK;
    return TCP_F_NONE;
}

const char *tcp_state_name(enum tcp_state s)
{
    static const char *names[TCP_STATE_MAX] = {
        "SYN_SENT", "SYN_RECV", "ESTABLISHED",
        "FIN_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE",
    };
    if (s < TCP_STATE_MAX) return names[s];
    return "UNKNOWN";
}

uint64_t tcp_timeout_ms(enum tcp_state s)
{
    switch (s) {
    case TCP_SYN_SENT:    return 120ULL   * 1000;
    case TCP_SYN_RECV:    return 60ULL    * 1000;
    case TCP_ESTABLISHED: return (uint64_t)g_est_timeout_secs * 1000;
    case TCP_FIN_WAIT:    return 120ULL   * 1000;
    case TCP_LAST_ACK:    return 30ULL    * 1000;
    case TCP_TIME_WAIT:   return 120ULL   * 1000;
    case TCP_CLOSE:       return 10ULL    * 1000;
    default:              return 60ULL    * 1000;
    }
}

/* Returns the new state after applying the transition.
 * Side effects: may set CT_S_ASSURED and tcp_fin_dir on *c.
 * Sets *unexpected=1 if the combination has no entry in the state table. */
static enum tcp_state tcp_next_state(struct conn *c, int dir, int fc, int *unexpected)
{
    enum tcp_state s = (enum tcp_state)c->tcp_state;
    *unexpected = 0;

    switch (s) {
    case TCP_SYN_SENT:
        if (fc == TCP_F_RST)   return TCP_CLOSE;
        if (fc == TCP_F_SYN    && dir == CT_DIR_ORIG)   return TCP_SYN_SENT;  /* retx */
        if (fc == TCP_F_SYNACK && dir == CT_DIR_REPLY)  return TCP_SYN_RECV;
        break;

    case TCP_SYN_RECV:
        if (fc == TCP_F_RST)   return TCP_CLOSE;
        if (fc == TCP_F_SYNACK && dir == CT_DIR_REPLY)  return TCP_SYN_RECV;  /* retx */
        if (fc == TCP_F_ACK    && dir == CT_DIR_ORIG) {
            c->status |= CT_S_ASSURED;
            return TCP_ESTABLISHED;
        }
        if (fc == TCP_F_FIN    && dir == CT_DIR_ORIG) {
            c->status |= CT_S_ASSURED;
            c->tcp_fin_dir = CT_DIR_ORIG;
            return TCP_FIN_WAIT;
        }
        break;

    case TCP_ESTABLISHED:
        if (fc == TCP_F_RST)   return TCP_CLOSE;
        if (fc == TCP_F_FIN) {
            c->tcp_fin_dir = (uint8_t)dir;
            return TCP_FIN_WAIT;
        }
        break;

    case TCP_FIN_WAIT:
        if (fc == TCP_F_RST)   return TCP_CLOSE;
        if (fc == TCP_F_FIN && dir != (int)c->tcp_fin_dir)
            return TCP_LAST_ACK;
        break;

    case TCP_LAST_ACK:
        if (fc == TCP_F_RST)   return TCP_CLOSE;
        if (fc == TCP_F_ACK && dir == (int)c->tcp_fin_dir)
            return TCP_TIME_WAIT;
        break;

    case TCP_TIME_WAIT:
    case TCP_CLOSE:
        /* reopen is handled upstream in conntrack.c */
        break;

    default:
        break;
    }

    *unexpected = 1;
    return s;
}

void tcp_init(struct conn *c, const struct pkt_info *pi, uint64_t now)
{
    (void)pi;
    c->tcp_state = TCP_SYN_SENT;
    c->timeout_at = now + tcp_timeout_ms(TCP_SYN_SENT);
}

int tcp_update(struct conn *c, int dir, const struct pkt_info *pi, uint64_t now)
{
    int fc = tcp_classify_flags(pi->l4.tcp.flags);
    enum tcp_state old_state = (enum tcp_state)c->tcp_state;
    int unexpected = 0;

    enum tcp_state new_state = tcp_next_state(c, dir, fc, &unexpected);

    if (unexpected)
        g_stats.tcp_unexpected++;

    c->timeout_at = now + tcp_timeout_ms(new_state);

    if (new_state != old_state) {
        c->tcp_state = (uint8_t)new_state;
        return 1;
    }
    return 0;
}
