#pragma once
#include "parse.h"
#include <stdint.h>
#include <stddef.h>

/* 16-byte hash key.  MUST be initialised with memset(&t,0,sizeof(t))
 * before filling — hash and memcmp operate on every byte. */
struct tuple {
    uint32_t src_ip;   /* network byte order */
    uint32_t dst_ip;   /* network byte order */
    union {
        struct { uint16_t sport, dport; } tcp;   /* also used by UDP */
        struct { uint16_t id; uint8_t type, code; } icmp;
        struct { uint16_t sport, dport; } udp;
    } u;
    uint8_t  proto;
    uint8_t  pad[3];   /* always 0 */
};

void         tuple_from_pkt(const struct pkt_info *pi, struct tuple *out);
struct tuple tuple_invert(const struct tuple *t);
int          tuple_eq(const struct tuple *a, const struct tuple *b);
void         tuple_print(const struct tuple *t);
