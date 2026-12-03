#include "capture.h"
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

static int g_ifindex;

int capture_open(const char *iface)
{
    g_ifindex = (int)if_nametoindex(iface);
    if (g_ifindex == 0) {
        fprintf(stderr, "capture: interface '%s' not found\n", iface);
        return -1;
    }

    /* protocol=0 avoids registering a hook before bind, preventing
     * stray packets from other interfaces queuing up early */
    int fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (fd < 0) {
        perror("socket(AF_PACKET)");
        return -1;
    }

    /* ETH_P_ALL is required: outgoing packets are only copied for
     * sockets registered with ETH_P_ALL; ETH_P_IP would miss them */
    struct sockaddr_ll sll = {0};
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = g_ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        perror("fcntl O_NONBLOCK");
        close(fd);
        return -1;
    }

    return fd;
}

void capture_close(int fd)
{
    close(fd);
}

/* Returns the true packet length (MSG_TRUNC); caller reads min(ret, buflen).
 * Returns 0 on EAGAIN, -1 on hard error. */
ssize_t capture_recv(int fd, void *buf, size_t buflen, int *out_pkttype)
{
    struct sockaddr_ll sll;
    socklen_t sll_len = sizeof(sll);

    ssize_t n = recvfrom(fd, buf, buflen, MSG_TRUNC,
                         (struct sockaddr *)&sll, &sll_len);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        return -1;
    }

    /* Extra defense: kernel should not deliver from other interfaces
     * once we're bound, but check anyway */
    if (sll.sll_ifindex != g_ifindex)
        return 0;

    if (out_pkttype)
        *out_pkttype = sll.sll_pkttype;

    return n;
}

void capture_print_stats(int fd)
{
    struct tpacket_stats ts;
    socklen_t len = sizeof(ts);
    if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &ts, &len) == 0)
        printf("kernel: tp_packets=%u tp_drops=%u\n", ts.tp_packets, ts.tp_drops);
    else
        perror("getsockopt PACKET_STATISTICS");
}
