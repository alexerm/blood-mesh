#include <assert.h>
#include <stdio.h>
#include "android_dns.h"
static size_t packet(uint8_t *p, const char *label, int mode);
#ifdef __linux__
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#include "io.h"
extern int bm_android_tun_fd, bm_android_dns_fd, bm_android_dns_mode;
static int partial_send;
ssize_t __real_send(int, const void *, size_t, int);
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
  return __real_send(fd, buf, partial_send ? 1 : len, flags);
}
static void io_test(void) {
  int tun[2], stream[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, tun) == 0);
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, stream) == 0);
  assert(fcntl(tun[0], F_SETFL, O_NONBLOCK) == 0);
  bm_android_tun_fd = tun[0]; bm_android_dns_fd = stream[0]; bm_android_dns_mode = 2;
  uint8_t p[256], frame[258], buf[HEAD+PACKET+TAIL]; uint32_t m[WORDS];
  size_t n = packet(p, "com", 2);
  assert(write(tun[1],p,n)==(ssize_t)n); assert(bm_tun_read(tun[0],buf,sizeof buf,m,WORDS)==0);
  assert(read(stream[1],frame,n+2)==(ssize_t)n+2);
  assert(frame[0]==0 && frame[1]==n && !memcmp(frame+2,p,n));
  n = packet(p,"mesh",2); assert(write(tun[1],p,n)==(ssize_t)n);
  assert(bm_tun_read(tun[0],buf,sizeof buf,m,WORDS)==1 && m[LEN]==n);
  partial_send=1; n=packet(p,"com",2); assert(write(tun[1],p,n)==(ssize_t)n);
  assert(bm_tun_read(tun[0],buf,sizeof buf,m,WORDS)==0 && bm_android_dns_fd==-1);
  assert(read(stream[1],frame,sizeof frame)==1); assert(read(stream[1],frame,sizeof frame)==0);
  bm_android_dns_mode=3; partial_send=0;
  n=packet(p,"mesh",3); assert(write(tun[1],p,n)==(ssize_t)n);
  assert(bm_tun_read(tun[0],buf,sizeof buf,m,WORDS)==1);
  uint8_t *q=buf+m[AT]; assert(q[16]==10 && q[17]==77 && q[18]==255 && q[19]==253);
  uint8_t addr[4]; memcpy(addr,q+12,4); memcpy(q+12,q+16,4); memcpy(q+16,addr,4);
  q[20]=0; q[21]=53; q[22]=0x12; q[23]=0x34; bm_dns_checksums(q,20,n-20);
  bm_tun_write(tun[0],buf,sizeof buf,m,WORDS);
  assert(read(tun[1],p,sizeof p)==(ssize_t)n && p[12]==1 && p[13]==1 && p[14]==1 && p[15]==1);
  assert(bm_dns_finish(bm_dns_sum(0,p,20))==0);
  assert(bm_dns_finish(bm_dns_sum(bm_dns_sum(0,p+12,8)+17+(uint32_t)(n-20),p+20,n-20))==0);
  close(tun[0]); close(tun[1]); close(stream[1]);
}
#endif

static size_t packet(uint8_t *p, const char *label, int mode) {
  static const uint8_t head[] = {0x45,0,0,0,0,0,0,0,64,17,0,0,10,77,0,2,10,77,255,253,0x12,0x34,0,53,0,0,0,1,0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,'x'};
  memset(p, 0, 256); memcpy(p, head, sizeof head);
  size_t n = sizeof head, l = strlen(label);
  p[n++] = (uint8_t)l; memcpy(p+n, label, l); n += l;
  p[n++] = 0; p[n++] = 0; p[n++] = 1; p[n++] = 0; p[n++] = 1;
  p[2] = n >> 8; p[3] = n; p[24] = (n-20) >> 8; p[25] = n-20;
  if (mode == 3) memset(p+16, 1, 4);
  bm_dns_checksums(p, 20, n-20);
  return n;
}
static void valid_checksums(uint8_t *p, size_t n) {
  assert(bm_dns_finish(bm_dns_sum(0,p,20)) == 0);
  assert(bm_dns_finish(bm_dns_sum(bm_dns_sum(0,p+12,8)+17+(uint32_t)(n-20),p+20,n-20)) == 0);
}
int main(void) {
  uint8_t p[256], original[256]; size_t n;
  n=packet(p,"MeSh",2); assert(bm_android_dns_query(p,n,2)==BM_DNS_PASS);
  n=packet(p,"com",2); assert(bm_android_dns_query(p,n,2)==BM_DNS_FORWARD);
  p[33]=2; assert(bm_android_dns_query(p,n,2)==BM_DNS_DROP);
  n=packet(p,"mesh",3); assert(bm_android_dns_query(p,n,3)==BM_DNS_PASS);
  assert(p[16]==10 && p[17]==77 && p[18]==255 && p[19]==253); valid_checksums(p,n);
  memcpy(original,p,n); memcpy(p+12,original+16,4); memcpy(p+16,original+12,4);
  p[20]=0; p[21]=53; p[22]=0x12; p[23]=0x34; bm_dns_checksums(p,20,n-20);
  bm_android_dns_reply(p,n); assert(p[12]==1 && p[13]==1 && p[14]==1 && p[15]==1); valid_checksums(p,n);
  n=packet(p,"com",3); memcpy(original,p,n); assert(bm_android_dns_query(p,n,3)==BM_DNS_PASS && !memcmp(p,original,n));
  /* The resolver follows the /16 that the phone picked, and an AAAA question passes like an A one. */
  n=packet(p,"mesh",3); p[13]=193; p[n-3]=28; bm_dns_checksums(p,20,n-20);
  assert(bm_android_dns_query(p,n,3)==BM_DNS_PASS && p[17]==193 && p[18]==255 && p[19]==253); valid_checksums(p,n);
  n=packet(p,"com",2); p[13]=193; assert(bm_android_dns_query(p,n,2)==BM_DNS_PASS);
  p[17]=193; assert(bm_android_dns_query(p,n,2)==BM_DNS_FORWARD);
  /* IPv6 packets between devices stay as they are, also with a UDP port 53. */
  memset(p,0,256); p[0]=0x60; p[5]=8; p[6]=17; p[7]=64; p[8]=p[24]=0xfd; p[9]=17; p[43]=53; p[45]=8;
  for (int mode=2; mode<4; mode++) {
    memcpy(original,p,48); assert(bm_android_dns_query(p,48,mode)==BM_DNS_PASS);
    bm_android_dns_reply(p,48); assert(!memcmp(p,original,48));
  }
  n=packet(p,"mesh",3); p[6]=0x20; assert(bm_android_dns_query(p,n,3)==BM_DNS_DROP);
  n=packet(p,"mesh",3); p[40]=0xc0; assert(bm_android_dns_query(p,n,3)==BM_DNS_DROP);
#ifdef __linux__
  io_test();
#endif
  puts("Android DNS packet tests passed");
}
