#define _DARWIN_C_SOURCE
/* Packet batches on macOS. See io.h. */
#ifdef __APPLE__
#include "io.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

int bm_udp_read(int fd, uint8_t *b, size_t bn, uint32_t *m, size_t mn) {
  size_t n = 0;
  for (; (n + 1) * PACKET <= bn && (n + 1) * WORDS <= mn; n++) {
    struct sockaddr_in a;
    socklen_t al = sizeof a;
    ssize_t got = recvfrom(fd, b + n * PACKET, PACKET, MSG_DONTWAIT, (struct sockaddr *)&a, &al);
    if (got < 0) break;
    uint32_t *p = m + n * WORDS;
    p[AT] = (uint32_t)(n * PACKET);
    p[LEN] = (uint32_t)got;
    p[IP] = ntohl(a.sin_addr.s_addr);
    p[PORT] = ntohs(a.sin_port);
  }
  return (int)n;
}

int bm_udp_write(int fd, uint32_t connected, const uint8_t *b, size_t bn, const uint32_t *m, size_t mn) {
  for (; mn >= WORDS; m += WORDS, mn -= WORDS) {
    if (!inside(m, bn)) continue;
    if (connected) {
      if (send(fd, b + m[AT], m[LEN], 0) < 0 && errno != ENOBUFS && errno != EAGAIN && errno != EINTR) return -1;
      continue;
    }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)m[PORT]);
    a.sin_addr.s_addr = htonl(m[IP]);
    (void)sendto(fd, b + m[AT], m[LEN], 0, (struct sockaddr *)&a, sizeof a);
  }
  return 0;
}

extern int bm_raw_fd;

/* Every utun packet starts with its address family, 4 bytes in network order. */
int bm_tun_read(int fd, uint8_t *b, size_t bn, uint32_t *m, size_t mn) {
  size_t n = 0, slot = HEAD + PACKET + TAIL;
  for (; (n + 1) * slot <= bn && (n + 1) * WORDS <= mn; n++) {
    uint32_t family;
    struct iovec v[2] = {{&family, sizeof family}, {b + n * slot + HEAD, PACKET}};
    ssize_t got = fd == bm_raw_fd ? recv(fd, v[1].iov_base, PACKET, 0) : readv(fd, v, 2);
    if (got <= 0) break;
    if (fd != bm_raw_fd) {
      if (got <= (ssize_t)sizeof family) continue;
      got -= sizeof family;
    }
    m[n * WORDS + AT] = (uint32_t)(n * slot + HEAD);
    m[n * WORDS + LEN] = (uint32_t)got;
  }
  return (int)n;
}

void bm_tun_write(int fd, const uint8_t *b, size_t bn, const uint32_t *m, size_t mn) {
  for (; mn >= WORDS; m += WORDS, mn -= WORDS) {
    if (!inside(m, bn) || !m[LEN]) continue;
    uint32_t family = htonl(b[m[AT]] >> 4 == 6 ? AF_INET6 : AF_INET);
    struct iovec v[2] = {{&family, sizeof family}, {(void *)(b + m[AT]), m[LEN]}};
    if (fd == bm_raw_fd) (void)send(fd, b + m[AT], m[LEN], 0);
    else (void)writev(fd, v, 2);
  }
}
#endif
