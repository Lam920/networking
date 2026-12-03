#pragma once
#include <stdint.h>
#include <stddef.h>

struct pkt_info {
    uint32_t src_ip;   /* network byte order */
    uint32_t dst_ip;   /* network byte order */
    uint8_t  proto;    /* IPPROTO_TCP / IPPROTO_UDP / IPPROTO_ICMP */
    uint32_t l3_len;   /* IP total length (for byte counters) */
    union {
        struct { uint16_t sport, dport; uint8_t flags; } tcp;  /* ports: network order */
        struct { uint8_t type, code; uint16_t id; }     icmp;  /* id: network order */
        struct { uint16_t sport, dport; }               udp;   /* ports: network order */
    } l4;
};

typedef enum {
    PARSE_OK,
    PARSE_OTHER,      /* non-IPv4 or unsupported L4 protocol */
    PARSE_MALFORMED,
    PARSE_FRAGMENT,
} parse_result_t;

parse_result_t parse_frame(const uint8_t *buf, size_t len, struct pkt_info *out);
