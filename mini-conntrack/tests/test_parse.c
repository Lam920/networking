/*
 * test_parse.c — Unit test cho module parse.c
 *
 * Mục tiêu: đảm bảo parse_frame() xử lý đúng mọi trường hợp:
 *   - Frame hợp lệ (TCP, UDP, ICMP)
 *   - VLAN tag 802.1Q
 *   - EtherType không phải IPv4
 *   - IPv4 header lỗi (ihl < 5, tot_len vượt buffer)
 *   - Fragment
 *   - TCP doff không hợp lệ
 *   - Frame bị cắt ngắn ở từng tầng
 *   - Ethernet padding (frame dài hơn gói IP)
 *
 * Chạy không cần root, không cần mạng.
 * Mọi test đều dùng mảng byte tự dựng.
 */

#include "parse.h"
#include "stats.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>

/* ---- Test framework đơn giản ---- */

static int g_pass = 0, g_fail = 0;

#define CHECK(name, expr) do {                                      \
    if (expr) {                                                     \
        printf("[PASS] %s\n", (name));                              \
        g_pass++;                                                   \
    } else {                                                        \
        printf("[FAIL] %s  (line %d)\n", (name), __LINE__);        \
        g_fail++;                                                   \
    }                                                               \
} while (0)

/* ---- Helpers để xây frame ---- */

/* Viết 2 byte big-endian vào *p */
static void w16(uint8_t *p, uint16_t v)
{
    p[0] = (v >> 8) & 0xFF;
    p[1] = v & 0xFF;
}

/* Viết 4 byte big-endian vào *p */
static void w32(uint8_t *p, uint32_t v)
{
    p[0] = (v >> 24) & 0xFF;
    p[1] = (v >> 16) & 0xFF;
    p[2] = (v >>  8) & 0xFF;
    p[3] = v & 0xFF;
}

/*
 * Dựng một Ethernet + IPv4 + TCP frame cơ bản.
 * src_ip/dst_ip: host byte order.
 * sport/dport:   host byte order.
 * flags: byte flags TCP (SYN=0x02, ACK=0x10, v.v.)
 * Trả về độ dài frame.
 */
static size_t make_tcp_frame(uint8_t *buf, size_t bufsz,
                              uint32_t src_ip, uint32_t dst_ip,
                              uint16_t sport, uint16_t dport,
                              uint8_t  flags)
{
    (void)bufsz;
    memset(buf, 0, 54);

    /* Ethernet */
    memset(buf,     0xFF, 6);  /* dst MAC */
    memset(buf + 6, 0x00, 6);  /* src MAC */
    w16(buf + 12, 0x0800);     /* IPv4 */

    /* IPv4 */
    uint8_t *ip = buf + 14;
    ip[0] = 0x45;              /* version=4, ihl=5 */
    w16(ip + 2, 40);           /* tot_len = 20 IP + 20 TCP */
    ip[8] = 64;                /* TTL */
    ip[9] = IPPROTO_TCP;
    w32(ip + 12, src_ip);
    w32(ip + 16, dst_ip);

    /* TCP */
    uint8_t *tcp = buf + 34;
    w16(tcp,     sport);
    w16(tcp + 2, dport);
    tcp[12] = 0x50;            /* doff=5 */
    tcp[13] = flags;

    return 54;
}

/*
 * Dựng Ethernet + IPv4 + ICMP echo request frame.
 * id: host byte order.
 */
static size_t make_icmp_frame(uint8_t *buf, size_t bufsz,
                               uint32_t src_ip, uint32_t dst_ip,
                               uint16_t id)
{
    (void)bufsz;
    memset(buf, 0, 42);

    /* Ethernet */
    memset(buf,     0xFF, 6);
    memset(buf + 6, 0x00, 6);
    w16(buf + 12, 0x0800);

    /* IPv4 */
    uint8_t *ip = buf + 14;
    ip[0] = 0x45;
    w16(ip + 2, 28);           /* 20 IP + 8 ICMP */
    ip[8] = 64;
    ip[9] = IPPROTO_ICMP;
    w32(ip + 12, src_ip);
    w32(ip + 16, dst_ip);

    /* ICMP echo request */
    uint8_t *icmp = buf + 34;
    icmp[0] = 8;               /* type = echo request */
    icmp[1] = 0;               /* code */
    w16(icmp + 4, id);         /* identifier */
    w16(icmp + 6, 1);          /* sequence */

    return 42;
}

/*
 * Dựng Ethernet + IPv4 + UDP frame.
 */
static size_t make_udp_frame(uint8_t *buf, size_t bufsz,
                              uint32_t src_ip, uint32_t dst_ip,
                              uint16_t sport, uint16_t dport)
{
    (void)bufsz;
    memset(buf, 0, 42);

    /* Ethernet */
    memset(buf,     0xFF, 6);
    memset(buf + 6, 0x00, 6);
    w16(buf + 12, 0x0800);

    /* IPv4 */
    uint8_t *ip = buf + 14;
    ip[0] = 0x45;
    w16(ip + 2, 28);           /* 20 IP + 8 UDP */
    ip[8] = 64;
    ip[9] = IPPROTO_UDP;
    w32(ip + 12, src_ip);
    w32(ip + 16, dst_ip);

    /* UDP */
    uint8_t *udp = buf + 34;
    w16(udp,     sport);
    w16(udp + 2, dport);
    w16(udp + 4, 8);           /* UDP length */

    return 42;
}

/* ---- Test cases ---- */

/*
 * TC01: Frame TCP hợp lệ
 * Kỳ vọng: PARSE_OK, proto=TCP, địa chỉ và port đúng.
 */
static void tc01_valid_tcp(void)
{
    uint8_t buf[64];
    struct pkt_info pi;

    size_t len = make_tcp_frame(buf, sizeof(buf),
                                0x0A000001, 0x0A000002,  /* 10.0.0.1 → 10.0.0.2 */
                                1234, 80,
                                0x02);  /* SYN */

    parse_result_t r = parse_frame(buf, len, &pi);

    CHECK("TC01 result=OK",         r == PARSE_OK);
    CHECK("TC01 proto=TCP",         pi.proto == IPPROTO_TCP);
    CHECK("TC01 src_ip",            pi.src_ip == htonl(0x0A000001));
    CHECK("TC01 dst_ip",            pi.dst_ip == htonl(0x0A000002));
    CHECK("TC01 sport",             ntohs(pi.l4.tcp.sport) == 1234);
    CHECK("TC01 dport",             ntohs(pi.l4.tcp.dport) == 80);
    CHECK("TC01 flags=SYN",         pi.l4.tcp.flags == 0x02);
}

/*
 * TC02: Frame ICMP echo request hợp lệ
 * Kỳ vọng: PARSE_OK, proto=ICMP, type=8, id đúng.
 */
static void tc02_valid_icmp(void)
{
    uint8_t buf[64];
    struct pkt_info pi;

    size_t len = make_icmp_frame(buf, sizeof(buf),
                                 0xC0A80001, 0xC0A80002,  /* 192.168.0.1 → 192.168.0.2 */
                                 0x1092);  /* id = 4242 decimal */

    parse_result_t r = parse_frame(buf, len, &pi);

    CHECK("TC02 result=OK",         r == PARSE_OK);
    CHECK("TC02 proto=ICMP",        pi.proto == IPPROTO_ICMP);
    CHECK("TC02 type=8",            pi.l4.icmp.type == 8);
    CHECK("TC02 code=0",            pi.l4.icmp.code == 0);
    CHECK("TC02 id",                ntohs(pi.l4.icmp.id) == 0x1092);
}

/*
 * TC03: Frame UDP hợp lệ
 * Kỳ vọng: PARSE_OK, proto=UDP, port đúng.
 */
static void tc03_valid_udp(void)
{
    uint8_t buf[64];
    struct pkt_info pi;

    size_t len = make_udp_frame(buf, sizeof(buf),
                                0x0A000001, 0x0A000002,
                                5353, 53);

    parse_result_t r = parse_frame(buf, len, &pi);

    CHECK("TC03 result=OK",         r == PARSE_OK);
    CHECK("TC03 proto=UDP",         pi.proto == IPPROTO_UDP);
    CHECK("TC03 sport",             ntohs(pi.l4.udp.sport) == 5353);
    CHECK("TC03 dport",             ntohs(pi.l4.udp.dport) == 53);
}

/*
 * TC04: VLAN tag 802.1Q (single)
 * Frame có 4 byte VLAN tag giữa MAC và IPv4.
 * Kỳ vọng: PARSE_OK, parse đúng TCP bên trong.
 */
static void tc04_vlan_tagged(void)
{
    /*
     * Cấu trúc:
     *   [0..5]  dst MAC
     *   [6..11] src MAC
     *   [12..13] 0x8100  (VLAN)
     *   [14..15] TCI
     *   [16..17] 0x0800  (IPv4 inner ethertype)
     *   [18..]  IPv4 + TCP
     */
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));

    memset(buf,     0xFF, 6);
    memset(buf + 6, 0x00, 6);
    w16(buf + 12, 0x8100);  /* VLAN */
    w16(buf + 14, 0x0001);  /* VID=1 */
    w16(buf + 16, 0x0800);  /* IPv4 */

    /* IPv4 at offset 18 */
    uint8_t *ip = buf + 18;
    ip[0] = 0x45;
    w16(ip + 2, 40);
    ip[8] = 64;
    ip[9] = IPPROTO_TCP;
    w32(ip + 12, 0x0A000001);
    w32(ip + 16, 0x0A000002);

    /* TCP at offset 38 */
    uint8_t *tcp = buf + 38;
    w16(tcp,     8080);
    w16(tcp + 2, 443);
    tcp[12] = 0x50;
    tcp[13] = 0x02;  /* SYN */

    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 58, &pi);

    CHECK("TC04 vlan result=OK",    r == PARSE_OK);
    CHECK("TC04 vlan proto=TCP",    pi.proto == IPPROTO_TCP);
    CHECK("TC04 vlan sport",        ntohs(pi.l4.tcp.sport) == 8080);
    CHECK("TC04 vlan dport",        ntohs(pi.l4.tcp.dport) == 443);
}

/*
 * TC05: EtherType không phải IPv4 (ARP = 0x0806)
 * Kỳ vọng: PARSE_OTHER
 */
static void tc05_non_ipv4_ethertype(void)
{
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    w16(buf + 12, 0x0806);  /* ARP */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 60, &pi);
    CHECK("TC05 ARP=OTHER",         r == PARSE_OTHER);
}

/*
 * TC06: IPv4 ihl < 5 (giá trị 4 → header length = 16, không hợp lệ)
 * Kỳ vọng: PARSE_MALFORMED
 */
static void tc06_ihl_too_small(void)
{
    uint8_t buf[64];
    make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1234, 80, 0x02);
    buf[14] = 0x44;  /* version=4, ihl=4 */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 54, &pi);
    CHECK("TC06 ihl=4=MALFORMED",   r == PARSE_MALFORMED);
}

/*
 * TC07: tot_len trong IPv4 lớn hơn kích thước buffer
 * Kỳ vọng: PARSE_MALFORMED (không phải 0 nên dùng đường 1, nhưng vượt len)
 */
static void tc07_tot_len_exceeds_buffer(void)
{
    uint8_t buf[64];
    size_t len = make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1234, 80, 0x02);
    w16(buf + 16, 500);  /* tot_len = 500 > frame len 54 */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, len, &pi);
    CHECK("TC07 tot_len>buf=MALFORMED", r == PARSE_MALFORMED);
}

/*
 * TC08: Ethernet padding — frame dài hơn gói IP
 * IPv4 tot_len=28 (IP+ICMP), nhưng frame = 60 bytes (Ethernet minimum).
 * Parser phải dùng tot_len, không phải độ dài frame.
 * Kỳ vọng: PARSE_OK với l3_len=28.
 */
static void tc08_ethernet_padding(void)
{
    uint8_t buf[64];
    size_t len = make_icmp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1);
    /* Thêm padding để đạt 60 byte */
    memset(buf + len, 0, 60 - len);
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 60, &pi);
    CHECK("TC08 padding result=OK",   r == PARSE_OK);
    CHECK("TC08 padding l3_len=28",   pi.l3_len == 28);
}

/*
 * TC09: IPv4 fragment (MF bit bật)
 * Kỳ vọng: PARSE_FRAGMENT
 */
static void tc09_fragment_mf(void)
{
    uint8_t buf[64];
    make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1234, 80, 0x02);
    w16(buf + 20, 0x2000);  /* flags: MF=1, frag_off=0 */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 54, &pi);
    CHECK("TC09 MF=FRAGMENT",       r == PARSE_FRAGMENT);
}

/*
 * TC10: IPv4 fragment (frag offset khác 0)
 * Kỳ vọng: PARSE_FRAGMENT
 */
static void tc10_fragment_offset(void)
{
    uint8_t buf[64];
    make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1234, 80, 0x02);
    w16(buf + 20, 0x0001);  /* frag_off=1 (8 bytes into fragment) */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 54, &pi);
    CHECK("TC10 frag_off=FRAGMENT", r == PARSE_FRAGMENT);
}

/*
 * TC11: TCP doff < 5 (giá trị 4 → 16 byte header, không hợp lệ)
 * Kỳ vọng: PARSE_MALFORMED
 */
static void tc11_tcp_doff_too_small(void)
{
    uint8_t buf[64];
    make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1234, 80, 0x02);
    buf[46] = 0x40;  /* doff=4 */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 54, &pi);
    CHECK("TC11 doff=4=MALFORMED",  r == PARSE_MALFORMED);
}

/*
 * TC12: TCP doff × 4 > bytes còn lại của gói IP (header TCP tràn ra ngoài)
 * Kỳ vọng: PARSE_MALFORMED
 */
static void tc12_tcp_doff_overflow(void)
{
    uint8_t buf[64];
    make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1234, 80, 0x02);
    buf[46] = 0xF0;  /* doff=15 → 60 byte header, nhưng chỉ có 20 byte TCP payload */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 54, &pi);
    CHECK("TC12 doff overflow=MALFORMED", r == PARSE_MALFORMED);
}

/*
 * TC13: Frame quá ngắn ở tầng Ethernet (< 14 bytes)
 * Kỳ vọng: PARSE_MALFORMED
 */
static void tc13_truncated_ethernet(void)
{
    uint8_t buf[16] = {0};
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 10, &pi);
    CHECK("TC13 short ether=MALFORMED", r == PARSE_MALFORMED);
}

/*
 * TC14: Frame cắt ngắn ngay sau EtherType (không có IPv4 header)
 * Kỳ vọng: PARSE_MALFORMED
 */
static void tc14_truncated_ipv4(void)
{
    uint8_t buf[20];
    memset(buf, 0, sizeof(buf));
    w16(buf + 12, 0x0800);
    struct pkt_info pi;
    /* Chỉ 16 bytes = 14 Ethernet + 2, không đủ 20 cho IPv4 header */
    parse_result_t r = parse_frame(buf, 16, &pi);
    CHECK("TC14 short IPv4=MALFORMED", r == PARSE_MALFORMED);
}

/*
 * TC15: Frame cắt ngắn ở L4 — IPv4 chỉ ra 20 byte TCP nhưng buffer thiếu
 * Kỳ vọng: PARSE_MALFORMED
 */
static void tc15_truncated_l4(void)
{
    uint8_t buf[64];
    make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1234, 80, 0x02);
    struct pkt_info pi;
    /* Chỉ truyền 40 bytes (14 Eth + 20 IP + 6 TCP) — TCP header không đủ 20 */
    parse_result_t r = parse_frame(buf, 40, &pi);
    CHECK("TC15 truncated L4=MALFORMED", r == PARSE_MALFORMED);
}

/*
 * TC16: ICMP type không phải 8 hay 0 (ví dụ type=3 = Destination Unreachable)
 * Kỳ vọng: PARSE_OTHER
 */
static void tc16_icmp_unsupported_type(void)
{
    uint8_t buf[64];
    make_icmp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 1);
    buf[34] = 3;  /* type = Destination Unreachable */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 42, &pi);
    CHECK("TC16 ICMP type=3=OTHER", r == PARSE_OTHER);
}

/*
 * TC17: ICMP echo reply (type=0) — phải được parse thành công
 * Kỳ vọng: PARSE_OK với type=0
 */
static void tc17_icmp_echo_reply(void)
{
    uint8_t buf[64];
    make_icmp_frame(buf, sizeof(buf), 0x0A000002, 0x0A000001, 42);
    buf[34] = 0;  /* type = echo reply */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 42, &pi);
    CHECK("TC17 ICMP reply=OK",     r == PARSE_OK);
    CHECK("TC17 type=0",            pi.l4.icmp.type == 0);
}

/*
 * TC18: Gói IP với protocol không được hỗ trợ (ví dụ OSPF = 89)
 * Kỳ vọng: PARSE_OTHER
 */
static void tc18_unsupported_proto(void)
{
    uint8_t buf[64];
    make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 0, 0, 0);
    buf[23] = 89;  /* proto = OSPF */
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, 54, &pi);
    CHECK("TC18 OSPF=OTHER",        r == PARSE_OTHER);
}

/*
 * TC19: l3_len được tính đúng từ tot_len (không phải độ dài buffer)
 */
static void tc19_l3_len_from_tot_len(void)
{
    uint8_t buf[64];
    size_t len = make_tcp_frame(buf, sizeof(buf), 0x0A000001, 0x0A000002, 80, 443, 0x10);
    struct pkt_info pi;
    parse_result_t r = parse_frame(buf, len, &pi);
    CHECK("TC19 l3_len=40",         r == PARSE_OK && pi.l3_len == 40);
}

/* ---- main ---- */

int main(void)
{
    printf("=== test_parse ===\n");

    tc01_valid_tcp();
    tc02_valid_icmp();
    tc03_valid_udp();
    tc04_vlan_tagged();
    tc05_non_ipv4_ethertype();
    tc06_ihl_too_small();
    tc07_tot_len_exceeds_buffer();
    tc08_ethernet_padding();
    tc09_fragment_mf();
    tc10_fragment_offset();
    tc11_tcp_doff_too_small();
    tc12_tcp_doff_overflow();
    tc13_truncated_ethernet();
    tc14_truncated_ipv4();
    tc15_truncated_l4();
    tc16_icmp_unsupported_type();
    tc17_icmp_echo_reply();
    tc18_unsupported_proto();
    tc19_l3_len_from_tot_len();

    printf("\nResults: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
