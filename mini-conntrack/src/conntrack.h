#pragma once
#include "tuple.h"
#include <stdint.h>
#include <uthash.h>

/* ---- Direction ---- */
enum ct_dir { CT_DIR_ORIG = 0, CT_DIR_REPLY = 1 };

/* ---- Status bits (set-only, never cleared except on destroy) ---- */
#define CT_S_SEEN_REPLY  (1u << 0)  /* at least one reply packet seen */
#define CT_S_ASSURED     (1u << 1)  /* connection confirmed real (TCP ESTABLISHED) */
#define CT_S_DYING       (1u << 2)  /* marked for deletion; ignore during lookup */
#define CT_S_SELF        (1u << 3)  /* orig tuple == reply tuple; only th[0] in table */

/* ---- Per-direction counters ---- */
struct ct_counter { uint64_t packets, bytes; };

/* ---- Hash entry (two per connection) ---- */
struct tuple_hash {
    struct tuple     t;    /* hash key */
    uint8_t          dir;  /* CT_DIR_ORIG or CT_DIR_REPLY */
    struct conn     *ct;   /* back-pointer to owning connection */
    UT_hash_handle   hh;
};

/* ---- Connection entry ---- */
struct conn {
    struct tuple_hash th[2];        /* th[0]=orig, th[1]=reply */
    uint16_t          status;       /* CT_S_* bits */
    uint8_t           tcp_state;    /* enum tcp_state; 0 for ICMP/UDP */
    uint8_t           tcp_fin_dir;  /* direction that sent the first FIN */
    uint64_t          timeout_at;   /* absolute expiry, monotonic ms */
    uint64_t          created_at;   /* creation time, monotonic ms */
    struct ct_counter cnt[2];       /* per-direction packet/byte counters */
    struct conn      *next_free;    /* free-list link */
};

/* ---- Lifecycle ---- */
void ct_init(int max_conn);
void ct_cleanup(void);

/* ---- Packet processing ---- */
void ct_process_packet(const struct pkt_info *pi, uint64_t now);

/* ---- Garbage collection (call every ~1 s) ---- */
void ct_gc(uint64_t now);

/* ---- Table dump & stats ---- */
void ct_dump(uint64_t now);
int  ct_active_count(void);
