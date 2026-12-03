#pragma once
#include <stdint.h>

struct global_stats {
    uint64_t packets_seen;
    uint64_t other;
    uint64_t malformed;
    uint64_t fragment;
    uint64_t invalid;
    uint64_t table_full;
    uint64_t tcp_unexpected;
    uint64_t conns_created;
    uint64_t conns_destroyed;
};

extern struct global_stats g_stats;
