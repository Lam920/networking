#pragma once
#include "conntrack.h"
#include <stdint.h>

void icmp_init(struct conn *c, const struct pkt_info *pi, uint64_t now);
void icmp_update(struct conn *c, int dir, const struct pkt_info *pi, uint64_t now);
