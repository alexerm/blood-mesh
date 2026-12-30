#define _POSIX_C_SOURCE 200809L
#include "fallback.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

/* A bounded stream carries two-byte lengths followed by one mesh datagram. */
enum { MAX_PACKET = 2048, QUEUE = 65536, CLIENTS = 64 };
struct stream {
    int tcp, udp, connecting;
    unsigned char in[MAX_PACKET + 2], out[QUEUE];
    size_t used, queued;
    long long touched;
};

static long long now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ? -1 : 0;
}
static int sock(int kind) {
    int fd = socket(AF_INET, kind, 0);
    if (fd < 0) return -1;
    if (nonblock(fd) < 0) { close(fd); return -1; }
#ifdef SO_NOSIGPIPE
    int yes = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof yes);
#endif
    return fd;
}
static struct sockaddr_in address(uint32_t ip, uint16_t port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = ip; a.sin_port = htons(port);
    return a;
}
static int bind_socket(int kind, uint32_t ip, uint16_t port) {
    int fd = sock(kind);
    if (fd < 0) return -1;
    if (kind == SOCK_STREAM) {
        int yes = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes) < 0) { close(fd); return -1; }
    }
    struct sockaddr_in a = address(ip, port);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { close(fd); return -1; }
    return fd;
}
static void reset(struct stream *s) {
    if (s->tcp >= 0) close(s->tcp);
    if (s->udp >= 0) close(s->udp);
    memset(s, 0, sizeof *s); s->tcp = s->udp = -1;
}
/* WireGuard handshake, transport and mesh relay frames. Authentication remains in mesh. */
static int mesh_packet(const unsigned char *p, size_t n) {
    if (n < 4 || p[1] || p[2] || p[3]) return 0;
    switch (p[0]) {
    case 1: return n == 148;
    case 2: return n == 92;
    case 3: return n == 64;
    case 4: return n >= 32 && n <= MAX_PACKET;
    case 16: return n >= 24 && n <= MAX_PACKET && mesh_packet(p + 20, n - 20); /* RELAY_HEADER in node.blood */
    case 17: return n == 4;
    default: return 0;
    }
}
static void queue_packet(struct stream *s, const unsigned char *p, size_t n) {
    if (!mesh_packet(p, n) || n + 2 > QUEUE - s->queued) return;
    s->out[s->queued++] = (unsigned char)(n >> 8);
    s->out[s->queued++] = (unsigned char)n;
    memcpy(s->out + s->queued, p, n); s->queued += n;
}
static int flush(struct stream *s) {
    if (!s->queued) return 0;
#ifdef MSG_NOSIGNAL
    ssize_t n = send(s->tcp, s->out, s->queued, MSG_NOSIGNAL);
#else
    ssize_t n = send(s->tcp, s->out, s->queued, 0);
#endif
    if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
    if (!n) return -1;
    s->queued -= (size_t)n;
    memmove(s->out, s->out + n, s->queued);
    return 0;
}
/* Read exactly one bounded frame at a time; partial TCP reads are retained. */
static int receive_stream(struct stream *s, int local, const struct sockaddr_in *peer, int have_peer) {
    for (;;) {
        size_t want = s->used < 2 ? 2 : 2 + ((size_t)s->in[0] << 8) + s->in[1];
        if (want > sizeof s->in || (s->used >= 2 && want <= 2)) return -1;
        if (s->used == want) {
            size_t n = want - 2;
            if (!mesh_packet(s->in + 2, n)) return -1;
            if (local) {
                if (have_peer) (void)sendto(local, s->in + 2, n, 0, (const struct sockaddr *)peer, sizeof *peer);
            } else (void)send(s->udp, s->in + 2, n, 0);
            s->used = 0; s->touched = now_ms();
            continue;
        }
        ssize_t n = recv(s->tcp, s->in + s->used, want - s->used, 0);
        if (n == 0) return -1;
        if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
        s->used += (size_t)n;
    }
}
static int connect_stream(struct stream *s, struct sockaddr_in dest) {
    s->tcp = sock(SOCK_STREAM);
    if (s->tcp < 0) return -1;
    int rc = connect(s->tcp, (struct sockaddr *)&dest, sizeof dest);
    if (rc < 0 && errno != EINPROGRESS) { close(s->tcp); s->tcp = -1; return -1; }
    s->connecting = rc < 0; s->touched = now_ms();
    return 0;
}
static int connected(struct stream *s) {
    int error = 0; socklen_t len = sizeof error;
    if (getsockopt(s->tcp, SOL_SOCKET, SO_ERROR, &error, &len) || error) return -1;
    s->connecting = 0;
    return 0;
}
static int serve(uint16_t tcp_port, uint16_t udp_port) {
    int listener = bind_socket(SOCK_STREAM, htonl(INADDR_ANY), tcp_port);
    if (listener < 0 || listen(listener, 64)) { perror("fallback listen"); if (listener >= 0) close(listener); return 1; }
    struct stream *s = calloc(CLIENTS, sizeof *s);
    if (!s) { close(listener); return 1; }
    for (int i = 0; i < CLIENTS; i++) s[i].tcp = s[i].udp = -1;
    struct sockaddr_in target = address(htonl(0x7f000001u), udp_port);
    fprintf(stderr, "fallback server listening on TCP %u\n", tcp_port);
    for (;;) {
        struct pollfd p[1 + CLIENTS * 2];
        p[0] = (struct pollfd){listener, POLLIN, 0};
        for (int i = 0; i < CLIENTS; i++) {
            p[1 + i * 2] = (struct pollfd){s[i].tcp, (short)(POLLIN | (s[i].queued ? POLLOUT : 0)), 0};
            p[2 + i * 2] = (struct pollfd){s[i].udp, POLLIN, 0};
        }
        if (poll(p, 1 + CLIENTS * 2, 1000) < 0) { if (errno == EINTR) continue; break; }
        if (p[0].revents & POLLIN) {
            int fd = accept(listener, NULL, NULL), i;
            for (i = 0; i < CLIENTS && s[i].tcp >= 0; i++) {}
            if (fd >= 0 && i < CLIENTS && nonblock(fd) == 0) {
#ifdef SO_NOSIGPIPE
                int yes = 1; (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof yes);
#endif
                s[i].tcp = fd; s[i].udp = sock(SOCK_DGRAM); s[i].touched = now_ms();
                if (s[i].udp < 0 || connect(s[i].udp, (struct sockaddr *)&target, sizeof target)) reset(&s[i]);
            } else if (fd >= 0) close(fd);
        }
        for (int i = 0; i < CLIENTS; i++) {
            if (s[i].tcp < 0) continue;
            short t = p[1 + i * 2].revents, u = p[2 + i * 2].revents;
            if ((t & (POLLERR | POLLHUP | POLLNVAL)) || (u & (POLLERR | POLLHUP | POLLNVAL)) ||
                ((t & POLLIN) && receive_stream(&s[i], 0, NULL, 0)) ||
                ((t & POLLOUT) && flush(&s[i])) || now_ms() - s[i].touched > 120000) { reset(&s[i]); continue; }
            if (u & POLLIN) {
                unsigned char b[MAX_PACKET]; ssize_t n = recv(s[i].udp, b, sizeof b, 0);
                if (n > 0) { queue_packet(&s[i], b, (size_t)n); s[i].touched = now_ms(); }
            }
        }
    }
    perror("fallback poll");
    for (int i = 0; i < CLIENTS; i++) reset(&s[i]);
    free(s); close(listener); return 1;
}
static int client(struct in_addr ip, uint16_t tcp_port, uint16_t udp_port, uint16_t local_port) {
#ifdef __linux__
    if (getenv("BM_ANDROID_PARENT")) {
        pid_t parent = getppid();
        if (parent <= 1 || prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent) return 1;
    }
#endif
    int local = bind_socket(SOCK_DGRAM, htonl(0x7f000001u), local_port);
    int udp = sock(SOCK_DGRAM);
    struct sockaddr_in remote_udp = address(ip.s_addr, udp_port), remote_tcp = address(ip.s_addr, tcp_port), peer;
    if (local < 0 || udp < 0 || connect(udp, (struct sockaddr *)&remote_udp, sizeof remote_udp)) {
        perror("fallback client socket"); if (local >= 0) close(local); if (udp >= 0) close(udp); return 1;
    }
    struct stream s; memset(&s, 0, sizeof s); s.tcp = s.udp = -1;
    int have_peer = 0, udp_ok = 0;
    const char *force = getenv("BM_FALLBACK_FORCE_TCP");
    int force_tcp = force && strcmp(force, "1") == 0;
    long long last_udp = 0, last_probe = 0, retry = 0;
    fprintf(stderr, "fallback client listening on 127.0.0.1:%u\n", local_port);
    fprintf(stderr, "fallback: TCP\n");
    for (;;) {
        long long now = now_ms();
        if (!udp_ok && s.tcp < 0 && now >= retry) { (void)connect_stream(&s, remote_tcp); retry = now + 1000; }
        if (udp_ok && now - last_udp > 5000) { udp_ok = 0; fprintf(stderr, "fallback: TCP\n"); }
        struct pollfd p[3] = {{local, POLLIN, 0}, {udp, POLLIN, 0},
            {s.tcp, (short)(POLLIN | ((s.connecting || s.queued) ? POLLOUT : 0)), 0}};
        if (poll(p, 3, 250) < 0) { if (errno == EINTR) continue; break; }
        now = now_ms();
        if (p[0].revents & POLLIN) {
            unsigned char b[MAX_PACKET]; struct sockaddr_in from; socklen_t nfrom = sizeof from;
            ssize_t n = recvfrom(local, b, sizeof b, 0, (struct sockaddr *)&from, &nfrom);
            if (n > 0 && mesh_packet(b, (size_t)n)) {
                peer = from; have_peer = 1;
                if (!force_tcp && (udp_ok || now - last_probe >= 1000)) { (void)send(udp, b, (size_t)n, 0); last_probe = now; }
                if (!udp_ok && s.tcp >= 0 && !s.connecting) queue_packet(&s, b, (size_t)n);
            }
        }
        // Consume ICMP errors on a connected UDP socket even while TCP carries the traffic.
        if (!force_tcp && (p[1].revents & (POLLIN | POLLERR))) {
            unsigned char b[MAX_PACKET]; ssize_t n = recv(udp, b, sizeof b, 0);
            if (n > 0 && mesh_packet(b, (size_t)n) && have_peer) {
                if (!udp_ok) fprintf(stderr, "fallback: UDP\n");
                udp_ok = 1; last_udp = now;
                (void)sendto(local, b, (size_t)n, 0, (struct sockaddr *)&peer, sizeof peer);
            }
        }
        short t = p[2].revents;
        if (s.tcp >= 0 && ((t & (POLLERR | POLLHUP | POLLNVAL)) ||
            (s.connecting && (t & POLLOUT) && connected(&s)) ||
            (!s.connecting && (t & POLLIN) && receive_stream(&s, local, &peer, have_peer)) ||
            (!s.connecting && (t & POLLOUT) && flush(&s)))) {
            reset(&s); retry = now + 1000;
        }
    }
    perror("fallback poll"); reset(&s); close(local); close(udp); return 1;
}
int bm_fallback(uint32_t server, const uint8_t *host, size_t host_len,
                uint32_t tcp_port, uint32_t udp_port, uint32_t local_port) {
    if (!tcp_port || tcp_port > 65535 || !udp_port || udp_port > 65535) return 1;
    if (server) return serve((uint16_t)tcp_port, (uint16_t)udp_port);
    if (!local_port || local_port > 65535 || host_len == 0 || host_len >= INET_ADDRSTRLEN) return 1;
    char name[INET_ADDRSTRLEN]; memcpy(name, host, host_len); name[host_len] = 0;
    struct in_addr ip;
    if (inet_pton(AF_INET, name, &ip) != 1) { fprintf(stderr, "fallback: expected an IPv4 address\n"); return 1; }
    return client(ip, (uint16_t)tcp_port, (uint16_t)udp_port, (uint16_t)local_port);
}
