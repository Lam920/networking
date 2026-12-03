#include "proto_icmp.h"

#define ICMP_TIMEOUT_MS (30ULL * 1000)

void icmp_init(struct conn *c, const struct pkt_info *pi, uint64_t now)
{
    (void)pi;
    c->tcp_state  = 0;
    c->timeout_at = now + ICMP_TIMEOUT_MS;
}

void icmp_update(struct conn *c, int dir, const struct pkt_info *pi, uint64_t now)
{
    (void)dir;
    (void)pi;
    c->timeout_at = now + ICMP_TIMEOUT_MS;
}
