#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/socket.h>
#include <stdio.h>
#include <unistd.h>
#include "../src/native/io.h"
int bm_packet_fd(const uint8_t *, size_t);
int main(void) {
  int s[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, s) == 0);
  char spec[32];
  int len = snprintf(spec, sizeof spec, "fd:%d", s[0]);
  assert(bm_packet_fd((uint8_t *)"fd:0",4) < 0);
  assert(bm_packet_fd((uint8_t *)"fd:3x",5) < 0);
  assert(bm_packet_fd((uint8_t *)spec,len) == s[0]);
  assert(fcntl(s[0],F_GETFL) & O_NONBLOCK);
  uint8_t buf[HEAD+PACKET+TAIL], p[] = {69,0,0,4};
  uint32_t m[WORDS] = {0};
  assert(write(s[1],p,sizeof p) == 4);
  assert(bm_tun_read(s[0],buf,sizeof buf,m,WORDS) == 1);
  assert(m[LEN] == 4 && buf[m[AT]] == 69);
  bm_tun_write(s[0],buf,sizeof buf,m,WORDS);
  assert(read(s[1],buf,sizeof buf) == 4 && buf[0] == 69);
  close(s[0]); close(s[1]);
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
  assert(bm_packet_fd((uint8_t *)spec,len) < 0);
}