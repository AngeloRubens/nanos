/* Checks that listen(fd, N) lets N connections wait in the accept queue.
 *
 * Nothing is ever accepted. Clients connect back to back to a listener on 127.0.0.1; a
 * connection counts as completed once its handshake finished on the client side, which is
 * what a SYN dropped on a full backlog prevents (the client then retransmits after 1 s or more (the initial SYN timeout is 1 s on Linux and 3 s in lwIP)).
 * The wait is 500 ms in total, below that retransmission interval, so only the connections
 * that fit in the backlog complete.
 *
 * The expected value is min(requested, net.core.somaxconn) where that file exists, and the
 * requested value otherwise. Linux admits one connection more than the backlog, hence the
 * +1 allowance in the second check, which uses a backlog of 10 to show the request stays the
 * limit for a value lower than the first one.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "../test_utils.h"

#define BACKLOG_BIG     600
#define BACKLOG_SMALL   10
#define CLIENTS_BIG     BACKLOG_BIG
#define CLIENTS_SMALL   30          /* more than the small backlog, so the excess is refused */
#define WAIT_MS         500         /* below the shortest SYN retransmission timeout (1 s) */
#define SOMAXCONN_PATH  "/proc/sys/net/core/somaxconn"

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int listener_create(struct sockaddr_in *addr, int backlog)
{
    socklen_t len = sizeof(*addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    test_assert(fd >= 0);
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr->sin_port = 0;
    test_assert(bind(fd, (struct sockaddr *) addr, sizeof(*addr)) == 0);
    test_assert(getsockname(fd, (struct sockaddr *) addr, &len) == 0);
    test_assert(listen(fd, backlog) == 0);
    return fd;
}

static int is_connected(int fd)
{
    struct sockaddr_in peer;
    socklen_t len = sizeof(peer);
    int err = 0;
    socklen_t errlen = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) != 0 || err != 0)
        return 0;
    return getpeername(fd, (struct sockaddr *) &peer, &len) == 0;
}

/* Connects nclients non-blocking sockets back to back, waits WAIT_MS in total and returns
 * how many completed the handshake. */
static int connect_burst(const struct sockaddr_in *addr, int nclients)
{
    struct pollfd *pfds = calloc(nclients, sizeof(*pfds));
    int *fds = calloc(nclients, sizeof(*fds));
    int pending = nclients, completed = 0;
    test_assert(pfds && fds);

    for (int i = 0; i < nclients; i++) {
        fds[i] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        test_assert(fds[i] >= 0);
        if (connect(fds[i], (struct sockaddr *) addr, sizeof(*addr)) < 0)
            test_assert(errno == EINPROGRESS);
        pfds[i].fd = fds[i];
        pfds[i].events = POLLOUT;
    }

    int64_t deadline = now_ms() + WAIT_MS;
    while (pending > 0) {
        int64_t left = deadline - now_ms();
        if (left <= 0)
            break;
        int n = poll(pfds, nclients, (int) left);
        if (n < 0) {
            test_assert(errno == EINTR);
            continue;
        }
        for (int i = 0; i < nclients && n > 0; i++) {
            if (pfds[i].fd < 0 || !pfds[i].revents)
                continue;
            n--;
            /* A socket that reported an event is done: either connected, or failed. */
            if (is_connected(fds[i]))
                completed++;
            pfds[i].fd = -1;
            pending--;
        }
    }

    /* Sockets still pending at the deadline were not counted, which is the intent. */
    for (int i = 0; i < nclients; i++)
        test_assert(close(fds[i]) == 0);
    free(pfds);
    free(fds);
    return completed;
}

static int read_somaxconn(void)
{
    FILE *f = fopen(SOMAXCONN_PATH, "r");
    int v;
    if (!f)
        return -1;
    if (fscanf(f, "%d", &v) != 1)
        v = -1;
    fclose(f);
    return v;
}

static void listen_backlog_test(void)
{
    struct sockaddr_in addr;
    int somaxconn = read_somaxconn();
    int expected = BACKLOG_BIG;
    int fd, completed;

    if (somaxconn >= 0 && somaxconn < expected)
        expected = somaxconn;

    /* 600 connections against a listen(fd, 600): all of them must fit. */
    fd = listener_create(&addr, BACKLOG_BIG);
    completed = connect_burst(&addr, CLIENTS_BIG);
    printf("listen_backlog: requested=%d somaxconn=%d expected=%d completed=%d\n",
           BACKLOG_BIG, somaxconn, expected, completed);
    test_assert(completed >= expected);
    test_assert(close(fd) == 0);

    /* A backlog of 10 must still be the limit: at most 11 on Linux, 10 otherwise. */
    fd = listener_create(&addr, BACKLOG_SMALL);
    completed = connect_burst(&addr, CLIENTS_SMALL);
    printf("listen_backlog: requested=%d completed=%d\n", BACKLOG_SMALL, completed);
    test_assert(completed >= BACKLOG_SMALL);
    test_assert(completed <= BACKLOG_SMALL + 1);
    test_assert(close(fd) == 0);

    /* A negative backlog means the largest one, not 1 (as on Linux). */
    expected = 300;
    if (somaxconn >= 0 && somaxconn < expected)
        expected = somaxconn;
    fd = listener_create(&addr, -1);
    completed = connect_burst(&addr, 300);
    printf("listen_backlog: requested=-1 expected=%d completed=%d\n", expected, completed);
    test_assert(completed >= expected);
    test_assert(close(fd) == 0);
}

int main(int argc, char **argv)
{
    listen_backlog_test();
    printf("listen_backlog test:\tOK\n");
    return 0;
}
