#define _GNU_SOURCE
#define _DARWIN_C_SOURCE
/* The tunnel device of macOS (utun), socket settings, and giving up root rights. */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* Rootless devices exchange packets with the parent process. */
int bm_raw_fd = -1;

/* A lost eviction leaves private streams open. Report even a full datagram queue. */
int bm_app_evict(int fd, const uint8_t *frame, size_t n) {
  if (fd < 0 || fd != bm_raw_fd || n != 40) return -1;
  ssize_t written;
  do { written = send(fd, frame, n, MSG_DONTWAIT); } while (written < 0 && errno == EINTR);
  return written == (ssize_t)n ? 0 : -1;
}
#ifdef __linux__
int bm_android_tun_fd = -1;
int bm_android_dns_fd = -1;
int bm_android_dns_mode = 0;
#include <sys/un.h>
#include <sys/prctl.h>
#include <signal.h>
#include <poll.h>

/* Android VpnService owns the route and passes its TUN over a one-use
   abstract socket. Only the parent app may supply the descriptor. */
static int android_tun(const uint8_t *name, size_t n) {
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  if (n != 36 || geteuid() == 0) return -1;
  pid_t parent = getppid();
  if (parent <= 1 || prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent) return -1;
  memcpy(a.sun_path + 1, name, n);
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (s < 0) return -1;
  int fd = -1;
  struct ucred peer;
  socklen_t len = sizeof peer;
  struct pollfd p = {.fd = s, .events = POLLIN};
  char byte;
  struct iovec iov = {&byte, 1};
  union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } buf;
  struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1,
                     .msg_control = buf.data, .msg_controllen = sizeof buf.data};
  if (!connect(s, (struct sockaddr *)&a, offsetof(struct sockaddr_un, sun_path) + 1 + n) &&
      !getsockopt(s, SOL_SOCKET, SO_PEERCRED, &peer, &len) &&
      peer.uid == geteuid() && peer.pid == parent && poll(&p, 1, 5000) > 0 &&
      recvmsg(s, &m, MSG_CMSG_CLOEXEC) == 1 && !(m.msg_flags & MSG_CTRUNC)) {
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
        c->cmsg_len == CMSG_LEN(sizeof fd)) memcpy(&fd, CMSG_DATA(c), sizeof fd);
  }
  if (fd < 0 || byte < 1 || byte > 3 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
    if (fd >= 0) close(fd);
    close(s);
    return -1;
  }
  if (byte == 2) bm_android_dns_fd = s;
  else close(s);
  bm_android_tun_fd = fd;
  bm_android_dns_mode = byte;
  bm_raw_fd = fd;
  return fd;
}
#endif

#ifdef __APPLE__
#include <net/if.h>
#include <arpa/inet.h>
#include <net/if_utun.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>

/* The Mac helper opens the device and owns its routes. Keep the four-byte
   utun packet header in io_mac.c by leaving bm_raw_fd unset. */
static int inherited_utun(void) {
  const int fd = 3;
  int type;
  struct sockaddr_ctl peer = {0};
  struct ctl_info info = {.ctl_name = UTUN_CONTROL_NAME};
  char name[IFNAMSIZ];
  socklen_t len = sizeof type, size = sizeof peer, n = sizeof name;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_DGRAM ||
      getpeername(fd, (struct sockaddr *)&peer, &size) || size != sizeof peer ||
      peer.sc_family != AF_SYSTEM || peer.ss_sysaddr != AF_SYS_CONTROL ||
      ioctl(fd, CTLIOCGINFO, &info) || peer.sc_id != info.ctl_id ||
      getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &n) ||
      n < 6 || n > sizeof name || name[n-1] || memcmp(name, "utun", 4)) return -1;
  for (size_t i = 4; i < n-1; ++i) {
    if (name[i] < '0' || name[i] > '9') return -1;
  }
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
      fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
  return fd;
}
#endif

int bm_packet_fd(const uint8_t *spec, size_t n) {
#ifdef __linux__
  if (n > 7 && !memcmp(spec, "fd:vpn:", 7)) return android_tun(spec + 7, n - 7);
#endif
  if (n < 4 || n > 13 || memcmp(spec, "fd:", 3) || geteuid() == 0) return -1;
#ifdef __APPLE__
  if (n == sizeof("fd:utun:3") - 1 && !memcmp(spec, "fd:utun:3", n)) return inherited_utun();
#endif
  int fd = 0;
  for (size_t i = 3; i < n; ++i) {
    int digit = spec[i] - '0';
    if (digit < 0 || digit > 9 || fd > (INT_MAX - digit) / 10) return -1;
    fd = 10 * fd + digit;
  }
  int type;
  socklen_t len = sizeof type;
  struct sockaddr_storage peer;
  socklen_t size = sizeof peer;
  if (fd < 3 || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) ||
      type != SOCK_DGRAM || getpeername(fd, (struct sockaddr *)&peer, &size) ||
      peer.ss_family != AF_UNIX || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
      fcntl(fd, F_SETFL, O_NONBLOCK) < 0) return -1;
  bm_raw_fd = fd;
  return fd;
}

#if defined(__APPLE__)

/* Opens the device `utunN`, or the next free one for `utun`. It disappears when the descriptor closes. */
int bm_tun_open(const uint8_t *name, size_t n) {
  if (n < 4 || n > 8 || memcmp(name, "utun", 4) != 0) return -1;
  uint32_t unit = 0; /* 0 picks a free device; utunN is unit N + 1 */
  for (size_t i = 4; i < n; i++) {
    if (name[i] < '0' || name[i] > '9') return -1;
    unit = unit * 10 + (uint32_t)(name[i] - '0');
  }
  if (n > 4) unit++;
  int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
  if (fd < 0) return -1;
  struct ctl_info info;
  memset(&info, 0, sizeof info);
  strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof info.ctl_name);
  struct sockaddr_ctl a;
  memset(&a, 0, sizeof a);
  if (ioctl(fd, CTLIOCGINFO, &info) < 0) goto fail;
  a.sc_len = sizeof a;
  a.sc_family = AF_SYSTEM;
  a.ss_sysaddr = AF_SYS_CONTROL;
  a.sc_id = info.ctl_id;
  a.sc_unit = unit;
  if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) goto fail;
  if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto fail;
  /* By default one packet may wait to be read, so the kernel and this program wake each other for
     every packet. 256 packets of 1280 bytes fit in the device's 512 KB buffer. */
  int waiting = 256;
  if (setsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_MAX_PENDING_PACKETS, &waiting, sizeof waiting) < 0) goto fail;
  return fd;
fail:
  close(fd);
  return -1;
}

#endif

/* Lets the kernel hold 4 MB of packets each way while the program is busy. The default (~200 KB) loses
   packets in bursts, which slows TCP inside the tunnel. A refusal leaves the system default. */
void bm_socket_buffers(int fd) {
  int n = 4 << 20;
#ifdef __linux__
  /* Root may pass the system limit. */
  if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &n, sizeof n) == 0 &&
      setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &n, sizeof n) == 0) return;
#endif
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &n, sizeof n);
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n);
}

/* Connected sockets, one per busy destination, that share the port of the main socket. On macOS a
   send that names its destination looks up the route each time: 22 us against 3.5 us on a connected
   socket. Linux has no such cost, so bm_link_open refuses there and the main socket does the work.
   The kernel hands a datagram to the connected socket of its sender, or else to the main socket. */
#if defined(__APPLE__)
/* Must run before the main socket is bound. */
int bm_share_port(int fd) {
  int on = 1;
  return setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof on);
}
int bm_link_open(uint32_t port, uint32_t ip, uint32_t peer_port) {
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_len = sizeof a;
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  if (bm_share_port(fd) < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) < 0) goto fail;
  a.sin_port = htons((uint16_t)peer_port);
  a.sin_addr.s_addr = htonl(ip);
  if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) goto fail;
  if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto fail;
  bm_socket_buffers(fd);
  return fd;
fail:
  close(fd);
  return -1;
}
#else
int bm_share_port(int fd) { (void)fd; return 0; }
int bm_link_open(uint32_t port, uint32_t ip, uint32_t peer_port) { (void)port; (void)ip; (void)peer_port; return -1; }
#endif
void bm_link_close(int fd) { close(fd); }

/* Continues as the owner of the folder `path`. Returns 0 when that is done or we are not root, -2 when
   the folder belongs to root and -1 after an error. */
int bm_drop_root(const uint8_t *path, size_t n) {
  char p[PATH_MAX];
  struct stat s;
  if (geteuid() != 0) return 0;
  if (n >= sizeof p) return -1;
  memcpy(p, path, n);
  p[n] = 0;
  if (stat(p, &s) < 0) return -1;
  if (s.st_uid == 0) return -2;
  /* The group of root is no better than root. */
  gid_t group = s.st_gid;
  if (group == 0) {
    struct passwd *u = getpwuid(s.st_uid);
    group = u && u->pw_gid ? u->pw_gid : (gid_t)s.st_uid;
  }
  if (setgroups(1, &group) < 0 || setgid(group) < 0 || setuid(s.st_uid) < 0) return -1;
  return setuid(0) == 0 ? -1 : 0;
}
