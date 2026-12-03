#include "capture.h"
#include "parse.h"
#include "conntrack.h"
#include "proto_tcp.h"
#include "output.h"
#include "stats.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <time.h>
#include <getopt.h>
#include <linux/if_packet.h>

/* ---- Time ---- */

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* ---- Signals ---- */

static volatile sig_atomic_t g_quit = 0;
static volatile sig_atomic_t g_dump = 0;

static void sig_handler(int signo)
{
    if (signo == SIGINT || signo == SIGTERM)
        g_quit = 1;
    else if (signo == SIGUSR1)
        g_dump = 1;
}

/* ---- CLI ---- */

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s -i IFACE [options]\n"
        "  -i, --iface NAME      Interface to capture on (required)\n"
        "  -m, --max-conn N      Connection pool size (default: 4096)\n"
        "  -e, --est-timeout SEC TCP ESTABLISHED timeout in seconds (default: 432000)\n"
        "  -q, --quiet           Suppress event log; only print dump and stats\n"
        "  -h, --help            Show this help\n",
        prog);
}

static struct option long_opts[] = {
    { "iface",       required_argument, NULL, 'i' },
    { "max-conn",    required_argument, NULL, 'm' },
    { "est-timeout", required_argument, NULL, 'e' },
    { "quiet",       no_argument,       NULL, 'q' },
    { "help",        no_argument,       NULL, 'h' },
    { NULL, 0, NULL, 0 }
};

/* ---- Main ---- */

int main(int argc, char *argv[])
{
    const char *iface       = NULL;
    int         max_conn    = 4096;
    uint32_t    est_timeout = 432000;
    int         quiet       = 0;

    int opt;
    while ((opt = getopt_long(argc, argv, "i:m:e:qh", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'i': iface       = optarg;                    break;
        case 'm': max_conn    = atoi(optarg);              break;
        case 'e': est_timeout = (uint32_t)atoi(optarg);   break;
        case 'q': quiet       = 1;                         break;
        case 'h': usage(argv[0]); return 0;
        default:  usage(argv[0]); return 1;
        }
    }

    if (!iface) {
        fprintf(stderr, "error: -i IFACE is required\n");
        usage(argv[0]);
        return 1;
    }
    if (max_conn <= 0) {
        fprintf(stderr, "error: --max-conn must be > 0\n");
        return 1;
    }

    /* Apply config */
    output_set_quiet(quiet);
    tcp_set_est_timeout(est_timeout);

    /* Signal handlers */
    struct sigaction sa = {0};
    sa.sa_handler = sig_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);

    /* Init subsystems */
    ct_init(max_conn);

    int cap_fd = capture_open(iface);
    if (cap_fd < 0) {
        ct_cleanup();
        return 1;
    }

    fprintf(stderr, "Listening on %s (pool=%d, est_timeout=%us)\n",
            iface, max_conn, est_timeout);

    /* ---- Main loop ---- */
    uint8_t  buf[65536];
    uint64_t last_gc = monotonic_ms();

    while (!g_quit) {
        if (g_dump) {
            uint64_t now = monotonic_ms();
            printf("--- table dump ---\n");
            ct_dump(now);
            printf("--- end dump ---\n");
            g_dump = 0;
        }

        uint64_t now = monotonic_ms();
        int64_t  til_gc = (int64_t)(last_gc + 1000 - now);
        int      poll_ms = (til_gc > 0) ? (int)til_gc : 0;

        struct pollfd pfd = { .fd = cap_fd, .events = POLLIN };
        int ret = poll(&pfd, 1, poll_ms);

        if (ret < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        if (pfd.revents & POLLIN) {
            /* Drain up to 256 packets per iteration so GC never starves */
            for (int i = 0; i < 256; i++) {
                int pkttype = 0;
                ssize_t n = capture_recv(cap_fd, buf, sizeof(buf), &pkttype);

                if (n == 0) break;   /* EAGAIN */
                if (n < 0) {
                    perror("recvfrom");
                    break;
                }

                g_stats.packets_seen++;

                /* Filter: keep HOST and OUTGOING only */
                if (pkttype != PACKET_HOST && pkttype != PACKET_OUTGOING) {
                    g_stats.other++;
                    continue;
                }

                /* Clamp available bytes to buffer size */
                size_t avail = ((size_t)n > sizeof(buf)) ? sizeof(buf) : (size_t)n;

                struct pkt_info pi;
                switch (parse_frame(buf, avail, &pi)) {
                case PARSE_OK:
                    ct_process_packet(&pi, monotonic_ms());
                    break;
                case PARSE_OTHER:
                    g_stats.other++;
                    break;
                case PARSE_MALFORMED:
                    g_stats.malformed++;
                    break;
                case PARSE_FRAGMENT:
                    g_stats.fragment++;
                    break;
                }
            }
        }

        /* GC tick */
        now = monotonic_ms();
        if (now - last_gc >= 1000) {
            ct_gc(now);
            last_gc = now;
        }
    }

    /* ---- Shutdown ---- */
    uint64_t now = monotonic_ms();
    printf("\n--- final table dump ---\n");
    ct_dump(now);
    output_stats(now);
    capture_print_stats(cap_fd);

    capture_close(cap_fd);
    ct_cleanup();
    return 0;
}
