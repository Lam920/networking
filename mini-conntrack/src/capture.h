#pragma once
#include <sys/types.h>

int     capture_open(const char *iface);
void    capture_close(int fd);
ssize_t capture_recv(int fd, void *buf, size_t buflen, int *out_pkttype);
void    capture_print_stats(int fd);
