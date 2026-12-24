#ifndef BM_ANDROID_DNS_H
#define BM_ANDROID_DNS_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { BM_DNS_PASS, BM_DNS_FORWARD, BM_DNS_DROP };

static unsigned bm_dns_u16(const uint8_t *p) { return ((unsigned)p[0] << 8) | p[1]; }

/* The question must be uncompressed and unique. Accept an optional EDNS OPT record. */
static int bm_dns_name(const uint8_t *d, size_t n) {
  if (n < 12 || (d[2] & 0x80) || (d[2] & 0x78) || (d[3] & 0x0f) ||
      bm_dns_u16(d + 4) != 1 || bm_dns_u16(d + 6) || bm_dns_u16(d + 8) ||
      bm_dns_u16(d + 10) > 1) return -1;
  size_t p = 12, labels = 0, last = 0, lastlen = 0;
  while (p < n && d[p]) {
    size_t len = d[p++];
    if (len > 63 || p + len > n || p + len - 12 > 254) return -1;
    last = p; lastlen = len; labels++; p += len;
  }
  if (!labels || p >= n || p + 5 > n) return -1;
  p += 5;
  if (bm_dns_u16(d + 10)) {
    if (p + 11 > n || d[p] || bm_dns_u16(d + p + 1) != 41) return -1;
    size_t options = bm_dns_u16(d + p + 9);
    p += 11;
    if (p + options != n) return -1;
    while (options) {
      if (options < 4) return -1;
      size_t len = bm_dns_u16(d + p + 2);
      if (len > options - 4) return -1;
      p += 4 + len; options -= 4 + len;
    }
  }
  if (p != n) return -1;
  if (lastlen != 4) return 0;
  return (d[last] | 32) == 'm' && (d[last + 1] | 32) == 'e' &&
         (d[last + 2] | 32) == 's' && (d[last + 3] | 32) == 'h';
}

static uint32_t bm_dns_sum(uint32_t sum, const uint8_t *p, size_t n) {
  while (n >= 2) { sum += bm_dns_u16(p); p += 2; n -= 2; }
  if (n) sum += (unsigned)*p << 8;
  return sum;
}
static uint16_t bm_dns_finish(uint32_t sum) {
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)~sum;
}
static void bm_dns_checksums(uint8_t *p, size_t ihl, size_t udp_len) {
  p[10] = p[11] = 0;
  uint16_t c = bm_dns_finish(bm_dns_sum(0, p, ihl));
  p[10] = c >> 8; p[11] = (uint8_t)c;
  uint8_t *u = p + ihl;
  if (u[6] || u[7]) {
    u[6] = u[7] = 0;
    uint32_t s = bm_dns_sum(0, p + 12, 8) + 17 + (uint32_t)udp_len;
    c = bm_dns_finish(bm_dns_sum(s, u, udp_len));
    if (!c) c = 0xffff;
    u[6] = c >> 8; u[7] = (uint8_t)c;
  }
}

/* Only the app's two DNS destinations are inspected. Fragmented UDP there is dropped. */
static int bm_android_dns_query(uint8_t *p, size_t n, int mode) {
  if (n < 20 || (p[0] >> 4) != 4 || p[9] != 17) return BM_DNS_PASS;
  int target = mode == 2 ? p[16] == p[12] && p[17] == p[13] && p[18] == 255 && p[19] == 253
                         : p[16] == 1 && p[17] == 1 && p[18] == 1 && p[19] == 1;
  if (!target) return BM_DNS_PASS;
  size_t ihl = (p[0] & 15) * 4;
  if (ihl < 20 || ihl > n || bm_dns_u16(p + 2) != n || (bm_dns_u16(p + 6) & 0x3fff)) return BM_DNS_DROP;
  if (n < ihl + 8) return BM_DNS_DROP;
  uint8_t *u = p + ihl;
  if (bm_dns_u16(u + 2) != 53) return BM_DNS_PASS;
  size_t len = bm_dns_u16(u + 4);
  if (len < 8 || len != n - ihl) return BM_DNS_DROP;
  int mesh = bm_dns_name(u + 8, len - 8);
  if (mesh < 0) return BM_DNS_DROP;
  if (mode == 2) return mesh ? BM_DNS_PASS : BM_DNS_FORWARD;
  if (mesh) {
    p[16] = p[12]; p[17] = p[13]; p[18] = 255; p[19] = 253;
    bm_dns_checksums(p, ihl, len);
  }
  return BM_DNS_PASS;
}
static void bm_android_dns_reply(uint8_t *p, size_t n) {
  if (n < 28 || (p[0] >> 4) != 4 || p[9] != 17 || p[12] != p[16] ||
      p[13] != p[17] || p[14] != 255 || p[15] != 253 || (bm_dns_u16(p + 6) & 0x3fff)) return;
  size_t ihl = (p[0] & 15) * 4;
  if (ihl < 20 || ihl + 8 > n || bm_dns_u16(p + 2) != n || bm_dns_u16(p + ihl) != 53 ||
      bm_dns_u16(p + ihl + 4) != n - ihl) return;
  p[12] = p[13] = p[14] = p[15] = 1;
  bm_dns_checksums(p, ihl, n - ihl);
}
#endif
