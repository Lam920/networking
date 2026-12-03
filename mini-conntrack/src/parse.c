#include "parse.h"
#include "stats.h"
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>

static uint16_t rd16_host(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, 2);
    return ntohs(v);
}

static uint16_t rd16_net(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, 2);
    return v;
}

static uint32_t rd32_net(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

parse_result_t parse_frame(const uint8_t *buf, size_t len, struct pkt_info *out)
{
    /* ---- Ethernet ---- */
    if (len < 14)
        return PARSE_MALFORMED;

    size_t offset = 12;
    uint16_t ethertype = rd16_host(buf + offset);
    offset += 2;  /* offset now points past ethertype field (=14) */

    /* Single VLAN tag */
    if (ethertype == 0x8100) {
        if (len < offset + 4)
            return PARSE_MALFORMED;
        offset += 2;  /* skip TCI; inner ethertype follows */
        ethertype = rd16_host(buf + offset);
        offset += 2;
    }

    if (ethertype != 0x0800)
        return PARSE_OTHER;

    /* ---- IPv4 ---- */
    size_t l3_start = offset;
    if (len < l3_start + 20)
        return PARSE_MALFORMED;

    uint8_t verihl  = buf[l3_start];
    uint8_t version = (verihl >> 4) & 0xF;
    uint8_t ihl     = verihl & 0xF;

    if (version != 4 || ihl < 5)
        return PARSE_MALFORMED;

    size_t ihl_bytes = (size_t)ihl * 4;
    if (l3_start + ihl_bytes > len)
        return PARSE_MALFORMED;

    uint16_t tot_len = rd16_host(buf + l3_start + 2);

    uint32_t l3_len;
    if (tot_len == 0) {
        /* GSO super-frame: use actual captured bytes */
        l3_len = (uint32_t)(len - l3_start);
    } else if (tot_len >= ihl_bytes && l3_start + (size_t)tot_len <= len) {
        l3_len = tot_len;
    } else {
        return PARSE_MALFORMED;
    }

    /* Fragment check: MF bit or non-zero offset → skip */
    uint16_t flags_frag = rd16_host(buf + l3_start + 6);
    if ((flags_frag & 0x2000) || (flags_frag & 0x1FFF))
        return PARSE_FRAGMENT;

    uint8_t  proto  = buf[l3_start + 9];
    uint32_t src_ip = rd32_net(buf + l3_start + 12);
    uint32_t dst_ip = rd32_net(buf + l3_start + 16);

    out->src_ip = src_ip;
    out->dst_ip = dst_ip;
    out->proto  = proto;
    out->l3_len = l3_len;

    /* Compute bytes available for L4 (bounded by both buffer and IP tot_len) */
    size_t l4_start = l3_start + ihl_bytes;
    size_t ip_end   = l3_start + (size_t)l3_len;
    if (ip_end > len)
        ip_end = len;
    if (ip_end <= l4_start)
        return PARSE_MALFORMED;
    size_t l4_avail = ip_end - l4_start;

    /* ---- L4 ---- */
    if (proto == IPPROTO_TCP) {
        if (l4_avail < 20)
            return PARSE_MALFORMED;

        uint8_t doff = (buf[l4_start + 12] >> 4) & 0xF;
        if (doff < 5 || (size_t)doff * 4 > l4_avail)
            return PARSE_MALFORMED;

        out->l4.tcp.sport = rd16_net(buf + l4_start);
        out->l4.tcp.dport = rd16_net(buf + l4_start + 2);
        out->l4.tcp.flags = buf[l4_start + 13];

    } else if (proto == IPPROTO_UDP) {
        if (l4_avail < 8)
            return PARSE_MALFORMED;

        out->l4.udp.sport = rd16_net(buf + l4_start);
        out->l4.udp.dport = rd16_net(buf + l4_start + 2);

    } else if (proto == IPPROTO_ICMP) {
        if (l4_avail < 8)
            return PARSE_MALFORMED;

        uint8_t type = buf[l4_start];
        uint8_t code = buf[l4_start + 1];

        if (type != 8 && type != 0)
            return PARSE_OTHER;

        out->l4.icmp.type = type;
        out->l4.icmp.code = code;
        out->l4.icmp.id   = rd16_net(buf + l4_start + 4);

    } else {
        return PARSE_OTHER;
    }

    return PARSE_OK;
}
