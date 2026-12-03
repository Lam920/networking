#include "conntrack.h"
#include "proto_tcp.h"
#include "proto_icmp.h"
#include "proto_udp.h"
#include "output.h"
#include "stats.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <netinet/in.h>
#include <uthash.h>

static struct tuple_hash *ct_table = NULL;
static struct conn       *conn_pool = NULL;
static struct conn       *free_list = NULL;
static int                pool_cap  = 0;

/* ---- Pool ---- */

void ct_init(int max_conn)
{
    pool_cap  = max_conn;
    conn_pool = calloc((size_t)max_conn, sizeof(struct conn));
    if (!conn_pool) {
        perror("calloc conn_pool");
        exit(1);
    }
    for (int i = 0; i < max_conn - 1; i++)
        conn_pool[i].next_free = &conn_pool[i + 1];
    conn_pool[max_conn - 1].next_free = NULL;
    free_list = &conn_pool[0];
}

static struct conn *pool_alloc(void)
{
    if (!free_list) return NULL;
    struct conn *c = free_list;
    free_list = c->next_free;
    memset(c, 0, sizeof(*c));
    return c;
}

static void pool_free(struct conn *c)
{
    memset(c, 0, sizeof(*c));
    c->next_free = free_list;
    free_list = c;
}

/* ---- Helpers ---- */

static int proto_may_create(const struct pkt_info *pi)
{
    switch (pi->proto) {
    case IPPROTO_TCP:
        return tcp_classify_flags(pi->l4.tcp.flags) == TCP_F_SYN;
    case IPPROTO_ICMP:
        return pi->l4.icmp.type == 8;
    case IPPROTO_UDP:
        return 1;
    default:
        return 0;
    }
}

static void conn_destroy(struct conn *c, const char *reason, uint64_t now)
{
    output_destroy(c, now, reason);

    if (c->status & CT_S_SELF) {
        HASH_DELETE(hh, ct_table, &c->th[CT_DIR_ORIG]);
    } else {
        HASH_DELETE(hh, ct_table, &c->th[CT_DIR_ORIG]);
        HASH_DELETE(hh, ct_table, &c->th[CT_DIR_REPLY]);
    }

    pool_free(c);
    g_stats.conns_destroyed++;
}

/* ---- Packet processing ---- */

void ct_process_packet(const struct pkt_info *pi, uint64_t now)
{
    struct tuple key;
    tuple_from_pkt(pi, &key);

    struct tuple_hash *th = NULL;
    HASH_FIND(hh, ct_table, &key, sizeof(struct tuple), th);

    /* Defensive: skip dying entries (should not appear, GC marks first) */
    if (th && (th->ct->status & CT_S_DYING))
        th = NULL;

    /* Lazy expiry */
    if (th && th->ct->timeout_at <= now) {
        conn_destroy(th->ct, "timeout", now);
        th = NULL;
    }

    int do_create = (th == NULL);

    if (!do_create) {
        struct conn *c = th->ct;
        int dir = th->dir;

        /* TCP reopen: SYN on a finished connection */
        if (pi->proto == IPPROTO_TCP) {
            int fc = tcp_classify_flags(pi->l4.tcp.flags);
            if (fc == TCP_F_SYN &&
                (c->tcp_state == TCP_TIME_WAIT ||
                 c->tcp_state == TCP_CLOSE)) {
                conn_destroy(c, "reopen", now);
                do_create = 1;
                /* Fall through to create below */
                goto create;
            }
        }

        /* SEEN_REPLY must be set before proto_update so that udp_update
         * sees the updated flag when computing the new timeout */
        if (dir == CT_DIR_REPLY)
            c->status |= CT_S_SEEN_REPLY;

        int state_changed = 0;
        if (pi->proto == IPPROTO_TCP)
            state_changed = tcp_update(c, dir, pi, now);
        else if (pi->proto == IPPROTO_ICMP)
            icmp_update(c, dir, pi, now);
        else if (pi->proto == IPPROTO_UDP)
            udp_update(c, dir, pi, now);

        c->cnt[dir].packets++;
        c->cnt[dir].bytes += pi->l3_len;

        if (state_changed)
            output_update(c, now);

        return;
    }

create:
    if (!proto_may_create(pi)) {
        g_stats.invalid++;
        return;
    }

    struct conn *c = pool_alloc();
    if (!c) {
        g_stats.table_full++;
        return;
    }

    struct tuple reply_key = tuple_invert(&key);

    c->th[CT_DIR_ORIG].t   = key;
    c->th[CT_DIR_ORIG].dir = CT_DIR_ORIG;
    c->th[CT_DIR_ORIG].ct  = c;

    c->th[CT_DIR_REPLY].t   = reply_key;
    c->th[CT_DIR_REPLY].dir = CT_DIR_REPLY;
    c->th[CT_DIR_REPLY].ct  = c;

    if (tuple_eq(&key, &reply_key)) {
        c->status |= CT_S_SELF;
        HASH_ADD(hh, ct_table, t, sizeof(struct tuple), &c->th[CT_DIR_ORIG]);
    } else {
        HASH_ADD(hh, ct_table, t, sizeof(struct tuple), &c->th[CT_DIR_ORIG]);
        HASH_ADD(hh, ct_table, t, sizeof(struct tuple), &c->th[CT_DIR_REPLY]);
    }

    c->created_at = now;

    if (pi->proto == IPPROTO_TCP)
        tcp_init(c, pi, now);
    else if (pi->proto == IPPROTO_ICMP)
        icmp_init(c, pi, now);
    else if (pi->proto == IPPROTO_UDP)
        udp_init(c, pi, now);

    c->cnt[CT_DIR_ORIG].packets++;
    c->cnt[CT_DIR_ORIG].bytes += pi->l3_len;

    output_new(c, now);
    g_stats.conns_created++;
}

/* ---- GC ---- */

void ct_gc(uint64_t now)
{
    struct tuple_hash *th, *tmp;

    /* Collect expired conn pointers first; destroying inside HASH_ITER
     * while also deleting non-current entries is not safe with uthash. */
    struct conn **expired = NULL;
    int n = 0, cap = 0;

    HASH_ITER(hh, ct_table, th, tmp) {
        /* Process each connection once via its ORIG entry */
        if (th->dir != CT_DIR_ORIG)
            continue;
        if (th->ct->status & CT_S_DYING)
            continue;
        if (th->ct->timeout_at <= now) {
            if (n >= cap) {
                cap = cap ? cap * 2 : 16;
                struct conn **tmp2 = realloc(expired, (size_t)cap * sizeof(*expired));
                if (!tmp2) { free(expired); return; }
                expired = tmp2;
            }
            expired[n++] = th->ct;
            th->ct->status |= CT_S_DYING;
        }
    }

    for (int i = 0; i < n; i++) {
        expired[i]->status &= (uint16_t)~CT_S_DYING;
        conn_destroy(expired[i], "timeout", now);
    }
    free(expired);
}

/* ---- Dump & stats ---- */

void ct_dump(uint64_t now)
{
    struct tuple_hash *th, *tmp;
    HASH_ITER(hh, ct_table, th, tmp) {
        if (th->dir != CT_DIR_ORIG)
            continue;
        output_dump_conn(th->ct, now);
    }
}

int ct_active_count(void)
{
    return (int)(g_stats.conns_created - g_stats.conns_destroyed);
}

void ct_cleanup(void)
{
    struct tuple_hash *th, *tmp;
    HASH_ITER(hh, ct_table, th, tmp) {
        HASH_DELETE(hh, ct_table, th);
    }
    free(conn_pool);
    conn_pool = NULL;
    free_list = NULL;
    pool_cap  = 0;
}
