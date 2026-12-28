/* cc nat-test/mac-utun-fd.c src/native/io_mac.c -o /tmp/mac-utun-fd */
#define _DARWIN_C_SOURCE
#include <assert.h>
#include <net/if_utun.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>
#include "../src/native/io.h"

/* Exercise the real datagram socket and packet framing without a privileged
   tunnel. Substitute only the kernel control identity and caller uid. */
static const char *ifname;
static unsigned control = 7;
static uid_t uid = 501;

static int test_peer(int fd, struct sockaddr *a, socklen_t *len) {
  if (!ifname) return getpeername(fd, a, len);
  assert(fd == 3 && *len >= sizeof(struct sockaddr_ctl));
  struct sockaddr_ctl ctl = {.sc_len = sizeof ctl, .sc_family = AF_SYSTEM,
      .ss_sysaddr = AF_SYS_CONTROL, .sc_id = control, .sc_unit = 12};
  memcpy(a, &ctl, sizeof ctl);
  *len = sizeof ctl;
  return 0;
}

static int option(int fd, int level, int opt, void *val, socklen_t *len) {
  if (level != SYSPROTO_CONTROL || !ifname) return getsockopt(fd, level, opt, val, len);
  assert(fd == 3 && opt == UTUN_OPT_IFNAME && *len > strlen(ifname));
  *len = strlen(ifname) + 1;
  memcpy(val, ifname, *len);
  return 0;
}

static int lookup(int fd, unsigned long op, struct ctl_info *info) {
  assert(fd == 3 && op == CTLIOCGINFO && !strcmp(info->ctl_name, UTUN_CONTROL_NAME));
  info->ctl_id = 7;
  return 0;
}

#define getpeername test_peer
#define getsockopt option
#define ioctl lookup
#define geteuid() uid
#include "../src/native/tun_shim.c"

#define packet(s) bm_packet_fd((const uint8_t *)(s), sizeof(s) - 1)
int main(void) {
  int s[2];
  close(3);
  close(4);
  assert(packet("fd:utun:3") == -1);
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, s) == 0 && s[0] == 3 && s[1] == 4);
  assert(packet("fd:utun:3") == -1);
  ifname = "utun11";
  assert(packet("fd:utun:4") == -1);
  assert(packet("fd:utun:03") == -1);
  assert(packet("fd:utun:3\0") == -1);
  assert(packet("fd:utun:3x") == -1);
  uid = 0;
  assert(packet("fd:utun:3") == -1);
  uid = 501;
  control = 8;
  assert(packet("fd:utun:3") == -1);
  control = 7;
  ifname = "utun1x";
  assert(packet("fd:utun:3") == -1);
  assert(!(fcntl(3, F_GETFL) & O_NONBLOCK));
  ifname = "utun11";
  assert(packet("fd:utun:3") == 3 && bm_raw_fd == -1);
  assert(fcntl(3, F_GETFD) & FD_CLOEXEC);
  assert(fcntl(3, F_GETFL) & O_NONBLOCK);
  uint8_t buf[HEAD+PACKET+TAIL], p[] = {0,0,0,AF_INET,69,0,0,4};
  uint32_t m[WORDS] = {0};
  assert(write(4,p,sizeof p) == sizeof p);
  assert(bm_tun_read(3,buf,sizeof buf,m,WORDS) == 1 && m[LEN] == 4);
  bm_tun_write(3,buf,sizeof buf,m,WORDS);
  assert(recv(4,buf,sizeof buf,MSG_DONTWAIT) == sizeof p && !memcmp(buf,p,sizeof p));
}
