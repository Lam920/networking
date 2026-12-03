/*
 * test_tuple.c — Unit test cho module tuple.c
 *
 * Mục tiêu: đảm bảo các phép toán trên struct tuple hoạt động đúng:
 *   - tuple_from_pkt: điền đúng từ pkt_info
 *   - tuple_invert: đảo đúng địa chỉ và port/type
 *   - Tính chất idempotent: invert(invert(t)) == t
 *   - ICMP: đổi type 8↔0 khi đảo
 *   - Padding luôn bằng 0 (quan trọng cho hash)
 *   - Self-tuple: tuple == invert(tuple) khi src==dst và cùng id/port
 */

#include "tuple.h"
#include "parse.h"
#include "stats.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>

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

/* ---- Helpers ---- */

static struct pkt_info make_tcp_pi(uint32_t src, uint32_t dst,
                                   uint16_t sport, uint16_t dport,
                                   uint8_t flags)
{
    struct pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    pi.src_ip = htonl(src);
    pi.dst_ip = htonl(dst);
    pi.proto  = IPPROTO_TCP;
    pi.l4.tcp.sport = htons(sport);
    pi.l4.tcp.dport = htons(dport);
    pi.l4.tcp.flags = flags;
    return pi;
}

static struct pkt_info make_udp_pi(uint32_t src, uint32_t dst,
                                   uint16_t sport, uint16_t dport)
{
    struct pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    pi.src_ip = htonl(src);
    pi.dst_ip = htonl(dst);
    pi.proto  = IPPROTO_UDP;
    pi.l4.udp.sport = htons(sport);
    pi.l4.udp.dport = htons(dport);
    return pi;
}

static struct pkt_info make_icmp_pi(uint32_t src, uint32_t dst,
                                    uint16_t id, uint8_t type)
{
    struct pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    pi.src_ip = htonl(src);
    pi.dst_ip = htonl(dst);
    pi.proto  = IPPROTO_ICMP;
    pi.l4.icmp.id   = htons(id);
    pi.l4.icmp.type = type;
    pi.l4.icmp.code = 0;
    return pi;
}

/* ---- Test cases ---- */

/*
 * TC01: tuple_from_pkt cho TCP
 * Kỳ vọng: src_ip, dst_ip, proto, sport, dport được điền đúng;
 *           pad[0..2] == 0.
 */
static void tc01_from_pkt_tcp(void)
{
    struct pkt_info pi = make_tcp_pi(0x0A000001, 0x0A000002, 1234, 80, 0x02);
    struct tuple t;
    tuple_from_pkt(&pi, &t);

    CHECK("TC01 src_ip",    t.src_ip == htonl(0x0A000001));
    CHECK("TC01 dst_ip",    t.dst_ip == htonl(0x0A000002));
    CHECK("TC01 proto=TCP", t.proto  == IPPROTO_TCP);
    CHECK("TC01 sport",     ntohs(t.u.tcp.sport) == 1234);
    CHECK("TC01 dport",     ntohs(t.u.tcp.dport) == 80);
    CHECK("TC01 pad=0",     t.pad[0] == 0 && t.pad[1] == 0 && t.pad[2] == 0);
}

/*
 * TC02: tuple_from_pkt cho ICMP
 * Kỳ vọng: id và type đúng; code luôn 0.
 */
static void tc02_from_pkt_icmp(void)
{
    struct pkt_info pi = make_icmp_pi(0x0A000001, 0x0A000002, 4242, 8);
    struct tuple t;
    tuple_from_pkt(&pi, &t);

    CHECK("TC02 proto=ICMP", t.proto == IPPROTO_ICMP);
    CHECK("TC02 id",         ntohs(t.u.icmp.id)   == 4242);
    CHECK("TC02 type=8",     t.u.icmp.type == 8);
    CHECK("TC02 code=0",     t.u.icmp.code == 0);
}

/*
 * TC03: tuple_from_pkt cho UDP
 */
static void tc03_from_pkt_udp(void)
{
    struct pkt_info pi = make_udp_pi(0x0A000001, 0x0A000002, 5000, 53);
    struct tuple t;
    tuple_from_pkt(&pi, &t);

    CHECK("TC03 proto=UDP", t.proto == IPPROTO_UDP);
    CHECK("TC03 sport",     ntohs(t.u.udp.sport) == 5000);
    CHECK("TC03 dport",     ntohs(t.u.udp.dport) == 53);
}

/*
 * TC04: Tính chất idempotent của tuple_invert cho TCP
 * invert(invert(t)) phải bằng t (theo từng byte — memcmp).
 */
static void tc04_invert_idempotent_tcp(void)
{
    struct pkt_info pi = make_tcp_pi(0x0A000001, 0x0A000002, 40312, 5000, 0x02);
    struct tuple orig;
    tuple_from_pkt(&pi, &orig);

    struct tuple inv  = tuple_invert(&orig);
    struct tuple back = tuple_invert(&inv);

    CHECK("TC04 invert idempotent", tuple_eq(&orig, &back));
}

/*
 * TC05: Tính chất idempotent của tuple_invert cho ICMP
 */
static void tc05_invert_idempotent_icmp(void)
{
    struct pkt_info pi = make_icmp_pi(0x0A000001, 0x0A000002, 1234, 8);
    struct tuple orig;
    tuple_from_pkt(&pi, &orig);

    struct tuple inv  = tuple_invert(&orig);
    struct tuple back = tuple_invert(&inv);

    CHECK("TC05 ICMP idempotent", tuple_eq(&orig, &back));
}

/*
 * TC06: Tính chất idempotent của tuple_invert cho UDP
 */
static void tc06_invert_idempotent_udp(void)
{
    struct pkt_info pi = make_udp_pi(0xC0A80001, 0x08080808, 55000, 53);
    struct tuple orig;
    tuple_from_pkt(&pi, &orig);

    struct tuple inv  = tuple_invert(&orig);
    struct tuple back = tuple_invert(&inv);

    CHECK("TC06 UDP idempotent", tuple_eq(&orig, &back));
}

/*
 * TC07: tuple_invert cho TCP đổi chiều đúng
 * Sau khi đảo: src↔dst, sport↔dport.
 */
static void tc07_invert_tcp_swaps(void)
{
    struct pkt_info pi = make_tcp_pi(0x0A000001, 0x0A000002, 40312, 5000, 0x02);
    struct tuple t;
    tuple_from_pkt(&pi, &t);
    struct tuple inv = tuple_invert(&t);

    CHECK("TC07 inv src_ip",  inv.src_ip == htonl(0x0A000002));
    CHECK("TC07 inv dst_ip",  inv.dst_ip == htonl(0x0A000001));
    CHECK("TC07 inv sport",   ntohs(inv.u.tcp.sport) == 5000);
    CHECK("TC07 inv dport",   ntohs(inv.u.tcp.dport) == 40312);
}

/*
 * TC08: ICMP echo — tuple_invert đổi type 8↔0
 */
static void tc08_icmp_type_swap(void)
{
    struct pkt_info pi8 = make_icmp_pi(0x0A000001, 0x0A000002, 42, 8);
    struct tuple t8;
    tuple_from_pkt(&pi8, &t8);
    struct tuple inv8 = tuple_invert(&t8);

    CHECK("TC08 type8→0", inv8.u.icmp.type == 0);
    CHECK("TC08 inv id",  ntohs(inv8.u.icmp.id) == 42);

    /* Đảo ngược: type=0 → type=8 */
    struct pkt_info pi0 = make_icmp_pi(0x0A000002, 0x0A000001, 42, 0);
    struct tuple t0;
    tuple_from_pkt(&pi0, &t0);
    struct tuple inv0 = tuple_invert(&t0);
    CHECK("TC08 type0→8", inv0.u.icmp.type == 8);
}

/*
 * TC09: Self-tuple — khi src==dst, sport==dport (loopback TCP)
 * tuple_invert phải trả về cùng tuple → tuple_eq phải trả về true.
 */
static void tc09_self_tuple_tcp(void)
{
    struct pkt_info pi = make_tcp_pi(0x7F000001, 0x7F000001, 8080, 8080, 0x02);
    struct tuple t;
    tuple_from_pkt(&pi, &t);
    struct tuple inv = tuple_invert(&t);
    CHECK("TC09 self TCP tuple_eq", tuple_eq(&t, &inv));
}

/*
 * TC10: Self-tuple ICMP — id giống nhau, type đảo lại (8→0) nên KHÔNG tự đảo.
 * Đây là trường hợp bình thường: ICMP self-tuple không tồn tại vì type khác.
 */
static void tc10_icmp_not_self(void)
{
    struct pkt_info pi = make_icmp_pi(0x7F000001, 0x7F000001, 999, 8);
    struct tuple t;
    tuple_from_pkt(&pi, &t);
    struct tuple inv = tuple_invert(&t);
    /* type=8 → inv.type=0 → chúng không bằng nhau */
    CHECK("TC10 ICMP not self", !tuple_eq(&t, &inv));
}

/*
 * TC11: Padding luôn 0 sau tuple_from_pkt
 * memset(0) đã đảm bảo điều này; test xác nhận không bị "ô nhiễm".
 */
static void tc11_padding_zero(void)
{
    struct pkt_info pi = make_tcp_pi(0x0A000001, 0x0A000002, 1111, 2222, 0x10);
    struct tuple t;
    /* Điền rác vào t trước để kiểm tra memset trong from_pkt */
    memset(&t, 0xAB, sizeof(t));
    tuple_from_pkt(&pi, &t);
    CHECK("TC11 pad[0]=0", t.pad[0] == 0);
    CHECK("TC11 pad[1]=0", t.pad[1] == 0);
    CHECK("TC11 pad[2]=0", t.pad[2] == 0);
}

/*
 * TC12: tuple_eq — hai tuple giống nhau và khác nhau
 */
static void tc12_tuple_eq(void)
{
    struct pkt_info pi1 = make_tcp_pi(0x0A000001, 0x0A000002, 80, 443, 0x02);
    struct pkt_info pi2 = make_tcp_pi(0x0A000001, 0x0A000002, 80, 443, 0x10);
    struct tuple t1, t2;
    tuple_from_pkt(&pi1, &t1);
    tuple_from_pkt(&pi2, &t2);
    /* flags không lưu trong tuple, nên hai tuple phải bằng nhau */
    CHECK("TC12 same tuple eq",  tuple_eq(&t1, &t2));

    struct pkt_info pi3 = make_tcp_pi(0x0A000001, 0x0A000003, 80, 443, 0x02);
    struct tuple t3;
    tuple_from_pkt(&pi3, &t3);
    CHECK("TC12 diff dst neq", !tuple_eq(&t1, &t3));
}

/* ---- main ---- */

int main(void)
{
    printf("=== test_tuple ===\n");

    tc01_from_pkt_tcp();
    tc02_from_pkt_icmp();
    tc03_from_pkt_udp();
    tc04_invert_idempotent_tcp();
    tc05_invert_idempotent_icmp();
    tc06_invert_idempotent_udp();
    tc07_invert_tcp_swaps();
    tc08_icmp_type_swap();
    tc09_self_tuple_tcp();
    tc10_icmp_not_self();
    tc11_padding_zero();
    tc12_tuple_eq();

    printf("\nResults: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
