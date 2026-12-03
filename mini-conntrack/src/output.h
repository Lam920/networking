#pragma once
#include "conntrack.h"
#include <stdint.h>

void output_set_quiet(int quiet);

void output_new(struct conn *c, uint64_t now);
void output_update(struct conn *c, uint64_t now);
void output_destroy(struct conn *c, uint64_t now, const char *reason);
void output_dump_conn(struct conn *c, uint64_t now);
void output_stats(uint64_t now);
