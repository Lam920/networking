#include "output.h"
#include "proto_tcp.h"
#include "stats.h"
#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <inttypes.h>

static int g_quiet = 0;

void output_set_quiet(int quiet) { g_quiet = quiet; }

static const char *proto_str(uint8_t proto)
{
    switch (proto) {
    case IPPROTO_TCP:  return "tcp";
    case IPPROTO_UDP:  return "udp";
    case IPPROTO_ICMP: return "icmp";
    default:           return "???";
    }
}

static int proto_num(uint8_t proto)
{
    switch (proto) {
    case IPPROTO_TCP:  return 6;
    case IPPROTO_UDP:  return 17;
    case IPPROTO_ICMP: return 1;
    default:           return 0;
    }
}

static void fmt_ip(uint32_t ip_net, char *buf, size_t bufsz)
{
    struct in_addr a = { .s_addr = ip_net };
    inet_ntop(AF_INET, &a, buf, (socklen_t)bufsz);
}

/* Print one tuple (src/dst/ports or type/code/id).
 * If cnt != NULL, appends "packets=N bytes=N". */
static void print_tuple(const struct tuple *t, const struct ct_counter *cnt)
{
    char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
    fmt_ip(t->src_ip, s, sizeof(s));
    fmt_ip(t->dst_ip, d, sizeof(d));

    if (t->proto == IPPROTO_TCP || t->proto == IPPROTO_UDP) {
        printf("src=%s dst=%s sport=%u dport=%u",
               s, d,
               ntohs(t->u.tcp.sport), ntohs(t->u.tcp.dport));
    } else {
        printf("src=%s dst=%s type=%u code=%u id=%u",
               s, d,
               t->u.icmp.type, t->u.icmp.code, ntohs(t->u.icmp.id));
    }

    if (cnt)
        printf(" packets=%" PRIu64 " bytes=%" PRIu64,
               cnt->packets, cnt->bytes);
}

/* timeout remaining in seconds */
static uint32_t remaining_secs(struct conn *c, uint64_t now)
{
    if (c->timeout_at <= now) return 0;
    return (uint32_t)((c->timeout_at - now) / 1000);
}

/* Core print routine.
 * event: "[NEW]", "[UPDATE]", "[DESTROY]", or NULL (dump).
 * reason: non-NULL only for [DESTROY].
 * show_counts: 1 for [DESTROY] and dump. */
static void print_conn(const char *event, struct conn *c, uint64_t now,
                       const char *reason, int show_counts)
{
    uint8_t proto = c->th[CT_DIR_ORIG].t.proto;

    if (event)
        printf("%-9s ", event);

    printf("%-4s %-2d %-6u ",
           proto_str(proto),
           proto_num(proto),
           remaining_secs(c, now));

    if (proto == IPPROTO_TCP)
        printf("%-11s ", tcp_state_name((enum tcp_state)c->tcp_state));

    /* Orig tuple */
    print_tuple(&c->th[CT_DIR_ORIG].t,
                show_counts ? &c->cnt[CT_DIR_ORIG] : NULL);

    /* Status flag between the two tuples */
    if (!(c->status & CT_S_SEEN_REPLY))
        printf(" [UNREPLIED]");

    printf(" ");
    print_tuple(&c->th[CT_DIR_REPLY].t,
                show_counts ? &c->cnt[CT_DIR_REPLY] : NULL);

    if (c->status & CT_S_ASSURED)
        printf(" [ASSURED]");

    if (reason)
        printf(" reason=%s", reason);

    printf("\n");
}

void output_new(struct conn *c, uint64_t now)
{
    if (!g_quiet) print_conn("[NEW]", c, now, NULL, 0);
}

void output_update(struct conn *c, uint64_t now)
{
    if (!g_quiet) print_conn("[UPDATE]", c, now, NULL, 0);
}

void output_destroy(struct conn *c, uint64_t now, const char *reason)
{
    if (!g_quiet) print_conn("[DESTROY]", c, now, reason, 1);
}

void output_dump_conn(struct conn *c, uint64_t now)
{
    print_conn(NULL, c, now, NULL, 1);
}

void output_stats(uint64_t now)
{
    (void)now;
    uint64_t active = g_stats.conns_created - g_stats.conns_destroyed;

    printf("\n--- stats ---\n");
    printf("packets_seen=%" PRIu64 "  other=%" PRIu64
           "  malformed=%" PRIu64 "  fragment=%" PRIu64
           "  invalid=%" PRIu64 "  table_full=%" PRIu64
           "  tcp_unexpected=%" PRIu64 "\n",
           g_stats.packets_seen, g_stats.other,
           g_stats.malformed, g_stats.fragment,
           g_stats.invalid, g_stats.table_full,
           g_stats.tcp_unexpected);
    printf("conns_created=%" PRIu64 "  conns_destroyed=%" PRIu64
           "  conns_active=%" PRIu64 "\n",
           g_stats.conns_created, g_stats.conns_destroyed, active);
}
