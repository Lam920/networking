#include "tuple.h"
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/in.h>

void tuple_from_pkt(const struct pkt_info *pi, struct tuple *out)
{
    memset(out, 0, sizeof(*out));
    out->src_ip = pi->src_ip;
    out->dst_ip = pi->dst_ip;
    out->proto  = pi->proto;

    if (pi->proto == IPPROTO_TCP) {
        out->u.tcp.sport = pi->l4.tcp.sport;
        out->u.tcp.dport = pi->l4.tcp.dport;
    } else if (pi->proto == IPPROTO_UDP) {
        out->u.udp.sport = pi->l4.udp.sport;
        out->u.udp.dport = pi->l4.udp.dport;
    } else if (pi->proto == IPPROTO_ICMP) {
        out->u.icmp.id   = pi->l4.icmp.id;
        out->u.icmp.type = pi->l4.icmp.type;
        out->u.icmp.code = 0;
    }
}

struct tuple tuple_invert(const struct tuple *t)
{
    struct tuple r;
    memset(&r, 0, sizeof(r));
    r.src_ip = t->dst_ip;
    r.dst_ip = t->src_ip;
    r.proto  = t->proto;

    if (t->proto == IPPROTO_TCP || t->proto == IPPROTO_UDP) {
        /* tcp and udp union members have identical layout */
        r.u.tcp.sport = t->u.tcp.dport;
        r.u.tcp.dport = t->u.tcp.sport;
    } else if (t->proto == IPPROTO_ICMP) {
        r.u.icmp.id   = t->u.icmp.id;
        r.u.icmp.type = (t->u.icmp.type == 8) ? 0 : 8;
        r.u.icmp.code = 0;
    }

    return r;
}

int tuple_eq(const struct tuple *a, const struct tuple *b)
{
    return memcmp(a, b, sizeof(*a)) == 0;
}

void tuple_print(const struct tuple *t)
{
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    struct in_addr sa = { .s_addr = t->src_ip };
    struct in_addr da = { .s_addr = t->dst_ip };
    inet_ntop(AF_INET, &sa, src, sizeof(src));
    inet_ntop(AF_INET, &da, dst, sizeof(dst));

    if (t->proto == IPPROTO_TCP || t->proto == IPPROTO_UDP) {
        printf("src=%s dst=%s sport=%u dport=%u",
               src, dst,
               ntohs(t->u.tcp.sport), ntohs(t->u.tcp.dport));
    } else {
        printf("src=%s dst=%s type=%u code=%u id=%u",
               src, dst,
               t->u.icmp.type, t->u.icmp.code, ntohs(t->u.icmp.id));
    }
}
