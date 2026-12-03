/*
 * test_tcp_sm.c — Unit test cho TCP state machine (proto_tcp.c)
 *
 * Mục tiêu: đảm bảo tcp_update() chuyển đổi trạng thái đúng:
 *   - Mọi dòng trong bảng 10.3 của README
 *   - Luồng handshake đầy đủ: SYN → SYN+ACK → ACK → FIN → FIN → ACK → TIME_WAIT
 *   - RST ở mọi trạng thái → CLOSE
 *   - Reopen: SYN trên TIME_WAIT/CLOSE
 *   - ASSURED được đặt đúng lúc (khi vào ESTABLISHED)
 *   - tcp_fin_dir được lưu đúng
 *
 * Test dùng proto_tcp.c trực tiếp (không qua conntrack.c).
 * Không cần root, không cần mạng.
 */

#include "proto_tcp.h"
#include "conntrack.h"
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

/* Khởi tạo một conn giả lập cho test.
 * Chỉ dùng các trường mà proto_tcp.c quan tâm. */
static struct conn make_conn_at_state(enum tcp_state s)
{
    struct conn c;
    memset(&c, 0, sizeof(c));
    c.tcp_state = (uint8_t)s;
    return c;
}

/* Dựng pkt_info TCP với flags cụ thể */
static struct pkt_info make_pi(uint8_t flags)
{
    struct pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    pi.proto = IPPROTO_TCP;
    pi.l4.tcp.flags = flags;
    return pi;
}

#define FLAGS_SYN     0x02
#define FLAGS_SYNACK  0x12
#define FLAGS_ACK     0x10
#define FLAGS_FIN     0x01
#define FLAGS_RST     0x04
#define FLAGS_FINACK  0x11

static uint64_t fake_now = 1000000;  /* ms giả lập */

/* ---- Từng dòng trong bảng 10.3 ---- */

/*
 * TC01: SYN_SENT + orig + SYN → SYN_SENT (retransmit, không đổi state)
 */
static void tc01_syn_sent_retx(void)
{
    struct conn c = make_conn_at_state(TCP_SYN_SENT);
    struct pkt_info pi = make_pi(FLAGS_SYN);
    int changed = tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC01 SYN retx no change",  changed == 0);
    CHECK("TC01 state=SYN_SENT",      c.tcp_state == TCP_SYN_SENT);
}

/*
 * TC02: SYN_SENT + reply + SYNACK → SYN_RECV
 */
static void tc02_syn_sent_synack(void)
{
    struct conn c = make_conn_at_state(TCP_SYN_SENT);
    struct pkt_info pi = make_pi(FLAGS_SYNACK);
    int changed = tcp_update(&c, CT_DIR_REPLY, &pi, fake_now);
    CHECK("TC02 SYN+ACK→SYN_RECV", changed == 1);
    CHECK("TC02 state=SYN_RECV",   c.tcp_state == TCP_SYN_RECV);
}

/*
 * TC03: SYN_SENT + RST → CLOSE
 */
static void tc03_syn_sent_rst(void)
{
    struct conn c = make_conn_at_state(TCP_SYN_SENT);
    struct pkt_info pi = make_pi(FLAGS_RST);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC03 RST→CLOSE", c.tcp_state == TCP_CLOSE);
}

/*
 * TC04: SYN_RECV + reply + SYNACK → SYN_RECV (retransmit SYN+ACK)
 */
static void tc04_syn_recv_synack_retx(void)
{
    struct conn c = make_conn_at_state(TCP_SYN_RECV);
    struct pkt_info pi = make_pi(FLAGS_SYNACK);
    int changed = tcp_update(&c, CT_DIR_REPLY, &pi, fake_now);
    CHECK("TC04 SYNACK retx",         changed == 0);
    CHECK("TC04 state=SYN_RECV",      c.tcp_state == TCP_SYN_RECV);
}

/*
 * TC05: SYN_RECV + orig + ACK → ESTABLISHED, ASSURED bật
 */
static void tc05_syn_recv_ack(void)
{
    struct conn c = make_conn_at_state(TCP_SYN_RECV);
    struct pkt_info pi = make_pi(FLAGS_ACK);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC05 ACK→ESTABLISHED",  c.tcp_state == TCP_ESTABLISHED);
    CHECK("TC05 ASSURED bit set",  c.status & CT_S_ASSURED);
}

/*
 * TC06: SYN_RECV + orig + FIN → FIN_WAIT, ASSURED bật, fin_dir=ORIG
 */
static void tc06_syn_recv_fin(void)
{
    struct conn c = make_conn_at_state(TCP_SYN_RECV);
    struct pkt_info pi = make_pi(FLAGS_FIN);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC06 FIN→FIN_WAIT",    c.tcp_state == TCP_FIN_WAIT);
    CHECK("TC06 ASSURED bit",     c.status & CT_S_ASSURED);
    CHECK("TC06 fin_dir=ORIG",    c.tcp_fin_dir == CT_DIR_ORIG);
}

/*
 * TC07: SYN_RECV + RST → CLOSE
 */
static void tc07_syn_recv_rst(void)
{
    struct conn c = make_conn_at_state(TCP_SYN_RECV);
    struct pkt_info pi = make_pi(FLAGS_RST);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC07 RST→CLOSE", c.tcp_state == TCP_CLOSE);
}

/*
 * TC08: ESTABLISHED + FIN (chiều orig) → FIN_WAIT, fin_dir=ORIG
 */
static void tc08_established_fin_orig(void)
{
    struct conn c = make_conn_at_state(TCP_ESTABLISHED);
    struct pkt_info pi = make_pi(FLAGS_FIN);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC08 FIN orig→FIN_WAIT", c.tcp_state == TCP_FIN_WAIT);
    CHECK("TC08 fin_dir=ORIG",      c.tcp_fin_dir == CT_DIR_ORIG);
}

/*
 * TC09: ESTABLISHED + FIN (chiều reply) → FIN_WAIT, fin_dir=REPLY
 */
static void tc09_established_fin_reply(void)
{
    struct conn c = make_conn_at_state(TCP_ESTABLISHED);
    struct pkt_info pi = make_pi(FLAGS_FIN);
    tcp_update(&c, CT_DIR_REPLY, &pi, fake_now);
    CHECK("TC09 FIN reply→FIN_WAIT", c.tcp_state == TCP_FIN_WAIT);
    CHECK("TC09 fin_dir=REPLY",      c.tcp_fin_dir == CT_DIR_REPLY);
}

/*
 * TC10: ESTABLISHED + RST → CLOSE
 */
static void tc10_established_rst(void)
{
    struct conn c = make_conn_at_state(TCP_ESTABLISHED);
    struct pkt_info pi = make_pi(FLAGS_RST);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC10 RST→CLOSE", c.tcp_state == TCP_CLOSE);
}

/*
 * TC11: FIN_WAIT + ≠fin_dir + FIN → LAST_ACK
 * fin_dir=ORIG, gói FIN đến từ REPLY
 */
static void tc11_fin_wait_other_fin(void)
{
    struct conn c = make_conn_at_state(TCP_FIN_WAIT);
    c.tcp_fin_dir = CT_DIR_ORIG;
    struct pkt_info pi = make_pi(FLAGS_FIN);
    tcp_update(&c, CT_DIR_REPLY, &pi, fake_now);
    CHECK("TC11 FIN other→LAST_ACK", c.tcp_state == TCP_LAST_ACK);
}

/*
 * TC12: FIN_WAIT + RST → CLOSE
 */
static void tc12_fin_wait_rst(void)
{
    struct conn c = make_conn_at_state(TCP_FIN_WAIT);
    c.tcp_fin_dir = CT_DIR_ORIG;
    struct pkt_info pi = make_pi(FLAGS_RST);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC12 RST→CLOSE", c.tcp_state == TCP_CLOSE);
}

/*
 * TC13: LAST_ACK + ==fin_dir + ACK → TIME_WAIT
 * fin_dir=ORIG, ACK từ ORIG
 */
static void tc13_last_ack_ack(void)
{
    struct conn c = make_conn_at_state(TCP_LAST_ACK);
    c.tcp_fin_dir = CT_DIR_ORIG;
    struct pkt_info pi = make_pi(FLAGS_ACK);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC13 ACK→TIME_WAIT", c.tcp_state == TCP_TIME_WAIT);
}

/*
 * TC14: LAST_ACK + RST → CLOSE
 */
static void tc14_last_ack_rst(void)
{
    struct conn c = make_conn_at_state(TCP_LAST_ACK);
    struct pkt_info pi = make_pi(FLAGS_RST);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC14 RST→CLOSE", c.tcp_state == TCP_CLOSE);
}

/*
 * TC15: TIME_WAIT và CLOSE — không có transition nào (trừ reopen)
 * Mọi gói đều giữ nguyên state.
 */
static void tc15_time_wait_no_transition(void)
{
    struct conn c = make_conn_at_state(TCP_TIME_WAIT);
    struct pkt_info pi = make_pi(FLAGS_ACK);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC15 TIME_WAIT stays", c.tcp_state == TCP_TIME_WAIT);
}

/*
 * TC16: Luồng handshake đầy đủ
 * SYN → SYN+ACK → ACK → FIN(orig) → FIN(reply) → ACK(orig) → TIME_WAIT
 * Đây là kịch bản happy path của TCP connection lifecycle.
 */
static void tc16_full_handshake(void)
{
    struct conn c;
    memset(&c, 0, sizeof(c));
    struct pkt_info pi;

    /* SYN → SYN_SENT */
    pi = make_pi(FLAGS_SYN);
    tcp_init(&c, &pi, fake_now);
    CHECK("TC16 init=SYN_SENT",   c.tcp_state == TCP_SYN_SENT);

    /* SYN+ACK → SYN_RECV */
    pi = make_pi(FLAGS_SYNACK);
    tcp_update(&c, CT_DIR_REPLY, &pi, fake_now);
    CHECK("TC16 →SYN_RECV",       c.tcp_state == TCP_SYN_RECV);

    /* ACK → ESTABLISHED, ASSURED */
    pi = make_pi(FLAGS_ACK);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC16 →ESTABLISHED",    c.tcp_state == TCP_ESTABLISHED);
    CHECK("TC16 ASSURED",         c.status & CT_S_ASSURED);

    /* FIN(orig) → FIN_WAIT */
    pi = make_pi(FLAGS_FIN);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC16 →FIN_WAIT",       c.tcp_state == TCP_FIN_WAIT);
    CHECK("TC16 fin_dir=ORIG",    c.tcp_fin_dir == CT_DIR_ORIG);

    /* FIN(reply) → LAST_ACK */
    pi = make_pi(FLAGS_FIN);
    tcp_update(&c, CT_DIR_REPLY, &pi, fake_now);
    CHECK("TC16 →LAST_ACK",       c.tcp_state == TCP_LAST_ACK);

    /* ACK(orig) → TIME_WAIT */
    pi = make_pi(FLAGS_ACK);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC16 →TIME_WAIT",      c.tcp_state == TCP_TIME_WAIT);
}

/*
 * TC17: SYN → RST → CLOSE (kết nối bị từ chối)
 */
static void tc17_syn_rst(void)
{
    struct conn c;
    memset(&c, 0, sizeof(c));
    struct pkt_info pi;

    pi = make_pi(FLAGS_SYN);
    tcp_init(&c, &pi, fake_now);

    pi = make_pi(FLAGS_RST);
    tcp_update(&c, CT_DIR_REPLY, &pi, fake_now);
    CHECK("TC17 RST→CLOSE",       c.tcp_state == TCP_CLOSE);
    CHECK("TC17 no ASSURED",      !(c.status & CT_S_ASSURED));
}

/*
 * TC18: Reopen từ TIME_WAIT
 * Hành vi: gói SYN trên TIME_WAIT — conntrack.c sẽ destroy và tạo mới.
 * Test này chỉ xác nhận classify_flags(SYN) == TCP_F_SYN, là điều kiện
 * conntrack.c kiểm tra để quyết định reopen.
 */
static void tc18_reopen_condition(void)
{
    int fc = tcp_classify_flags(FLAGS_SYN);
    CHECK("TC18 SYN → TCP_F_SYN",        fc == TCP_F_SYN);

    /* TIME_WAIT không có transition thông thường với SYN — g_stats.tcp_unexpected tăng */
    uint64_t before = g_stats.tcp_unexpected;
    struct conn c = make_conn_at_state(TCP_TIME_WAIT);
    struct pkt_info pi = make_pi(FLAGS_SYN);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now);
    CHECK("TC18 TIME_WAIT+SYN stays",    c.tcp_state == TCP_TIME_WAIT);
    CHECK("TC18 tcp_unexpected++",       g_stats.tcp_unexpected == before + 1);
}

/*
 * TC19: Timeout được refresh sau mỗi packet
 * Sau SYN_SENT, timeout_at phải > fake_now.
 */
static void tc19_timeout_refresh(void)
{
    struct conn c;
    memset(&c, 0, sizeof(c));
    struct pkt_info pi = make_pi(FLAGS_SYN);
    tcp_init(&c, &pi, fake_now);
    CHECK("TC19 timeout set",    c.timeout_at > fake_now);

    /* ACK data packet không đổi state nhưng phải refresh timeout */
    uint64_t t1 = c.timeout_at;
    pi = make_pi(FLAGS_ACK);
    tcp_update(&c, CT_DIR_ORIG, &pi, fake_now + 5000);
    CHECK("TC19 timeout refreshed", c.timeout_at > t1);
}

/*
 * TC20: Flag classifier — tất cả lớp flag
 */
static void tc20_flag_classifier(void)
{
    CHECK("TC20 RST",    tcp_classify_flags(FLAGS_RST)                 == TCP_F_RST);
    CHECK("TC20 SYNACK", tcp_classify_flags(FLAGS_SYNACK)              == TCP_F_SYNACK);
    CHECK("TC20 SYN",    tcp_classify_flags(FLAGS_SYN)                 == TCP_F_SYN);
    CHECK("TC20 FIN",    tcp_classify_flags(FLAGS_FIN)                 == TCP_F_FIN);
    CHECK("TC20 ACK",    tcp_classify_flags(FLAGS_ACK)                 == TCP_F_ACK);
    CHECK("TC20 NONE",   tcp_classify_flags(0x00)                      == TCP_F_NONE);
    /* RST có ưu tiên cao nhất: RST+SYN vẫn là RST */
    CHECK("TC20 RST+SYN→RST", tcp_classify_flags(FLAGS_RST | FLAGS_SYN) == TCP_F_RST);
}

/* ---- main ---- */

int main(void)
{
    printf("=== test_tcp_sm ===\n");

    tc01_syn_sent_retx();
    tc02_syn_sent_synack();
    tc03_syn_sent_rst();
    tc04_syn_recv_synack_retx();
    tc05_syn_recv_ack();
    tc06_syn_recv_fin();
    tc07_syn_recv_rst();
    tc08_established_fin_orig();
    tc09_established_fin_reply();
    tc10_established_rst();
    tc11_fin_wait_other_fin();
    tc12_fin_wait_rst();
    tc13_last_ack_ack();
    tc14_last_ack_rst();
    tc15_time_wait_no_transition();
    tc16_full_handshake();
    tc17_syn_rst();
    tc18_reopen_condition();
    tc19_timeout_refresh();
    tc20_flag_classifier();

    printf("\nResults: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
