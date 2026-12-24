#define _GNU_SOURCE
/* The tunnel device on Linux. See io.h. */
#ifdef __linux__
#include "io.h"
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <sys/socket.h>
#include "android_dns.h"

extern int bm_android_tun_fd, bm_android_dns_fd, bm_android_dns_mode;

/* Opens or creates the TUN device `name`, non-blocking and without packet headers. */
int bm_tun_open(const uint8_t *name, size_t n) {
  struct ifreq r;
  memset(&r, 0, sizeof r);
  if (n == 0 || n >= sizeof r.ifr_name) return -1;
  memcpy(r.ifr_name, name, n);
  r.ifr_flags = IFF_TUN | IFF_NO_PI;
  int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
  if (fd >= 0 && ioctl(fd, TUNSETIFF, &r) < 0) { close(fd); return -1; }
  return fd;
}

int bm_tun_read(int fd, uint8_t *b, size_t bn, uint32_t *m, size_t mn) {
  size_t n = 0, slot = HEAD + PACKET + TAIL;
  while ((n + 1) * slot <= bn && (n + 1) * WORDS <= mn) {
    ssize_t got = read(fd, b + n * slot + HEAD, PACKET);
    if (got <= 0) break;
    uint8_t *packet = b + n * slot + HEAD;
    if (fd == bm_android_tun_fd && bm_android_dns_mode >= 2) {
      int action = bm_android_dns_query(packet, (size_t)got, bm_android_dns_mode);
      if (action == BM_DNS_FORWARD) {
        uint8_t frame[PACKET + 2];
        frame[0] = (uint8_t)((size_t)got >> 8);
        frame[1] = (uint8_t)got;
        memcpy(frame + 2, packet, (size_t)got);
        if (bm_android_dns_fd >= 0) {
          ssize_t sent = send(bm_android_dns_fd, frame, (size_t)got + 2, MSG_DONTWAIT | MSG_NOSIGNAL);
          if (sent > 0 && sent != got + 2) {
            close(bm_android_dns_fd);
            bm_android_dns_fd = -1;
          }
        }
        continue;
      }
      if (action == BM_DNS_DROP) continue;
    }
    m[n * WORDS + AT] = (uint32_t)(n * slot + HEAD);
    m[n * WORDS + LEN] = (uint32_t)got;
    n++;
  }
  return (int)n;
}

void bm_tun_write(int fd, const uint8_t *b, size_t bn, const uint32_t *m, size_t mn) {
  for (; mn >= WORDS; m += WORDS, mn -= WORDS) {
    if (!inside(m, bn)) continue;
    if (fd == bm_android_tun_fd && bm_android_dns_mode == 3 && m[LEN] <= PACKET) {
      uint8_t packet[PACKET];
      memcpy(packet, b + m[AT], m[LEN]);
      bm_android_dns_reply(packet, m[LEN]);
      (void)write(fd, packet, m[LEN]);
    } else (void)write(fd, b + m[AT], m[LEN]);
  }
}
#endif
