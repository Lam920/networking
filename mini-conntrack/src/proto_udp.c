#include "proto_udp.h"

/* Unreplied UDP connection expires quickly; refresh to 180 s once we see a reply */
#define UDP_TIMEOUT_UNREPLIED_MS  (30ULL  * 1000)
#define UDP_TIMEOUT_REPLIED_MS    (180ULL * 1000)

void udp_init(struct conn *c, const struct pkt_info *pi, uint64_t now)
{
    (void)pi;
    c->tcp_state  = 0;
    c->timeout_at = now + UDP_TIMEOUT_UNREPLIED_MS;
}

void udp_update(struct conn *c, int dir, const struct pkt_info *pi, uint64_t now)
{
    (void)pi;
    /* Once we have seen traffic both ways, use the longer timeout */
    uint64_t tmo = (c->status & CT_S_SEEN_REPLY)
                   ? UDP_TIMEOUT_REPLIED_MS
                   : UDP_TIMEOUT_UNREPLIED_MS;
    /* For the reply packet itself, SEEN_REPLY is set by the caller *before*
     * udp_update is called, so this direction check is correct. */
    (void)dir;
    c->timeout_at = now + tmo;
}
