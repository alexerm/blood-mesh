#define _GNU_SOURCE
/* Datagram batches on Linux. See io.h. */
#ifdef __linux__
#include "io.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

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
  (void)connected; /* Linux uses no connected sockets */
  for (; mn >= WORDS; m += WORDS, mn -= WORDS) {
    struct sockaddr_in a;
    if (!inside(m, bn)) continue;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)m[PORT]);
    a.sin_addr.s_addr = htonl(m[IP]);
    (void)sendto(fd, b + m[AT], m[LEN], MSG_DONTWAIT, (struct sockaddr *)&a, sizeof a);
  }
  return 0;
}
#endif
