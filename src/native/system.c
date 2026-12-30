#define _GNU_SOURCE
#define _DARWIN_C_SOURCE
/* Addresses, routes, names and forwarding of this system. See system.h. */
#include "system.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <net/if_utun.h>
#include <net/route.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#else
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#endif

enum { TEXT = 65536, LINES = 1024, MTU = 1280, SECONDS = 20 };
enum { NAT = 1, EXIT };

struct range { uint32_t net, bits; };
struct forward { struct range from, to; uint32_t kind; };
/* The first 48 bits of the addresses of a mesh. */
struct net6 { uint8_t b[6]; };
struct forward6 { struct net6 from, to; };
/* What the text asks for, or what is applied now. */
struct state {
  uint32_t address, exit, dns;
  uint8_t address6[16]; /* zeros for none */
  size_t routes, forwards;
  struct range route[LINES];
  struct forward forward[LINES];
  size_t routes6, forwards6;
  struct net6 route6[LINES];
  struct forward6 forward6[LINES];
  char names[TEXT];
};

/* Only the helper uses these. */
static char dev[IFNAMSIZ];
static unsigned dev_index;
static struct state now, want;
static int address_own; /* 1 when this helper set the address */
static int started;     /* 1 after the first text was applied */
static int closing;     /* 1 when only the block of an exit stays */
static int apply_dns(void);

static uint32_t mask(uint32_t bits) { return bits ? 0xffffffffu << (32 - bits) : 0; }
static int within(struct range r, uint32_t net, uint32_t bits) { return r.bits >= bits && (r.net & mask(bits)) == net; }
static const struct range private_ranges[] = {{0x0a000000, 8}, {0xac100000, 12}, {0xc0a80000, 16}, {0x64400000, 10}};
static int is_private(struct range r) {
  for (size_t i = 0; i < 4; i++) if (within(r, private_ranges[i].net, private_ranges[i].bits)) return 1;
  return 0;
}

/* Whether a range has addresses of the internet. */
static int is_public(struct range r) {
  uint32_t top = r.net >> 24;
  if (r.bits < 8) return top < 224;
  return !is_private(r) && top != 0 && top != 127 && top < 224 && r.net >> 16 != 0xa9fe;
}

/* A short text in one of 16 buffers, enough for the arguments of one command. */
static char *text(const char *format, ...) {
  static char all[16][64];
  static unsigned next;
  char *s = all[next++ % 16];
  va_list a;
  va_start(a, format);
  vsnprintf(s, sizeof all[0], format, a);
  va_end(a);
  return s;
}
static char *ip_text(uint32_t ip) { return text("%u.%u.%u.%u", ip >> 24, ip >> 16 & 255, ip >> 8 & 255, ip & 255); }
static char *range_text(struct range r) { return text("%s/%u", ip_text(r.net), r.bits); }

static char *net6_text(struct net6 n) { return text("%x:%x:%x::/48", n.b[0] << 8 | n.b[1], n.b[2] << 8 | n.b[3], n.b[4] << 8 | n.b[5]); }

/* ---- Reading the wanted state ---- */

static int eat(const char **s, const char *word) {
  size_t n = strlen(word);
  if (strncmp(*s, word, n) != 0) return 0;
  *s += n;
  return 1;
}

/* A decimal number without leading zeros, at most `max`. */
static int number(const char **s, uint32_t max, uint32_t *out) {
  const char *p = *s;
  uint32_t v = 0;
  for (; *p >= '0' && *p <= '9' && p - *s < 3; p++) v = v * 10 + (uint32_t)(*p - '0');
  if (p == *s || (**s == '0' && p - *s > 1) || v > max) return 0;
  *s = p;
  *out = v;
  return 1;
}

static int address(const char **s, uint32_t *out) {
  uint32_t v = 0, part;
  for (int i = 0; i < 4; i++) {
    if ((i && !eat(s, ".")) || !number(s, 255, &part)) return 0;
    v = v << 8 | part;
  }
  *out = v;
  return is_private((struct range){v, 32});
}

static int range(const char **s, struct range *r) {
  return address(s, &r->net) && eat(s, "/") && number(s, 32, &r->bits) && r->bits >= 8 && (r->net & ~mask(r->bits)) == 0 && is_private(*r);
}

/* An IPv6 /48 under fd00::/8, up to a space or the end. */
static int range6(const char **s, struct net6 *out) {
  char b[INET6_ADDRSTRLEN];
  uint8_t a[16];
  size_t n = strcspn(*s, "/");
  if (n >= sizeof b) return 0;
  memcpy(b, *s, n);
  b[n] = 0;
  *s += n;
  if (inet_pton(AF_INET6, b, a) != 1 || a[0] != 0xfd || !eat(s, "/48")) return 0;
  for (int i = 6; i < 16; i++) if (a[i]) return 0;
  memcpy(out->b, a, 6);
  return 1;
}

/* Domains under .mesh, with one space between them. */
static int domains(const char *s) {
  for (;;) {
    size_t n = strcspn(s, " "), label = 0;
    if (n < 6 || n > 253 || memcmp(s + n - 5, ".mesh", 5) != 0) return 0;
    for (size_t i = 0; i < n; i++) {
      char c = s[i];
      if (c == '.') { if (label == 0) return 0; label = 0; continue; }
      if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') || ++label > 63) return 0;
    }
    if (!s[n]) return 1;
    s += n + 1;
  }
}

static int parse_line(const char *s, struct state *w) {
  uint32_t ip;
  if (eat(&s, "address ")) {
    if (w->address || !address(&s, &ip) || *s) return -1;
    w->address = ip;
  } else if (eat(&s, "address6 ")) {
    uint8_t six[16];
    if (w->address6[0] || inet_pton(AF_INET6, s, six) != 1 || six[0] != 0xfd) return -1;
    memcpy(w->address6, six, sizeof six);
  } else if (eat(&s, "route ")) {
    struct range r;
    if (!range(&s, &r) || *s) return -1;
    for (size_t i = 0; i < w->routes; i++) if (memcmp(&w->route[i], &r, sizeof r) == 0) return 0;
    w->route[w->routes++] = r;
  } else if (strcmp(s, "exit") == 0) {
    w->exit = 1;
  } else if (eat(&s, "dns ")) {
    if (w->dns || !address(&s, &ip) || !eat(&s, " ") || !domains(s)) return -1;
    w->dns = ip;
    memcpy(w->names, s, strlen(s) + 1);
  } else if (eat(&s, "forward ")) {
    struct forward f;
    memset(&f, 0, sizeof f);
    if (!range(&s, &f.from) || !eat(&s, " ")) return -1;
    if (strcmp(s, "exit") == 0) f.kind = EXIT;
    else if (!range(&s, &f.to)) return -1;
    else if (!*s) f.kind = NAT;
    else return -1;
    w->forward[w->forwards++] = f;
  } else if (eat(&s, "route6 ")) {
    struct net6 r;
    if (!range6(&s, &r) || *s) return -1;
    for (size_t i = 0; i < w->routes6; i++) if (memcmp(&w->route6[i], &r, sizeof r) == 0) return 0;
    w->route6[w->routes6++] = r;
  } else if (eat(&s, "forward6 ")) {
    struct forward6 f;
    if (!range6(&s, &f.from) || !eat(&s, " ") || !range6(&s, &f.to) || *s) return -1;
    w->forward6[w->forwards6++] = f;
  } else return -1;
  return 0;
}

/* `b` has room for one byte after `n`. Returns -1 when a line was refused, -2 for too many lines. */
static int parse(char *b, size_t n, struct state *w) {
  int result = 0;
  memset(w, 0, sizeof *w);
  b[n] = 0;
  for (size_t at = 0, lines = 0; at < n; lines++) {
    char *end = memchr(b + at, '\n', n - at);
    size_t len = end ? (size_t)(end - b) - at : n - at;
    b[at + len] = 0;
    if (lines == LINES) return -2;
    if (strlen(b + at) != len || parse_line(b + at, w) < 0) result = -1;
    at += len + 1;
  }
  return result;
}

/* ---- Running programs ---- */

static long milliseconds(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void nap(void) { nanosleep(&(struct timespec){0, 500000}, NULL); }

/* Moves bytes between the pipe and `in` or `out` until the program closes its end. Returns -1 when
   the time is over, or when `out` is too small. */
static int exchange(int fd, const char *in, char *out, size_t size, long end) {
  size_t n = 0, left = in ? strlen(in) : 0;
  if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) return -1;
  while (in ? left > 0 : n + 1 < size) {
    struct pollfd p = {fd, in ? POLLOUT : POLLIN, 0};
    long wait = end - milliseconds();
    if (wait <= 0) return -1;
    if (poll(&p, 1, (int)wait) <= 0) continue;
    ssize_t k = in ? write(fd, in, left) : read(fd, out + n, size - 1 - n);
    if (k < 0 && (errno == EINTR || errno == EAGAIN)) continue;
    if (k <= 0) return in ? -1 : 0;
    if (in) { in += k; left -= (size_t)k; } else { n += (size_t)k; out[n] = 0; }
  }
  return in ? 0 : -1;
}

/* Runs a program without environment, for at most 20 seconds. Gives it `in` or keeps what it prints
   in `out`, when one of these is not NULL. `quiet` drops its error messages. */
static int run_with(char *const argv[], const char *in, char *out, size_t size, int quiet) {
  char *env[] = {NULL};
  int p[2] = {-1, -1}, status = 0, failed, result = 0;
  long end = milliseconds() + SECONDS * 1000;
  pid_t pid;
  sigset_t set;
  posix_spawn_file_actions_t files;
  posix_spawnattr_t attr;
  if (out) out[0] = 0;
  if (!argv[0]) return -1;
  if (in || out) {
    if (pipe(p) < 0) return -1;
    if (fcntl(p[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(p[1], F_SETFD, FD_CLOEXEC) < 0) { close(p[0]); close(p[1]); return -1; }
  }
  posix_spawn_file_actions_init(&files);
  posix_spawnattr_init(&attr);
  if (in) posix_spawn_file_actions_adddup2(&files, p[0], 0);
  if (out) posix_spawn_file_actions_adddup2(&files, p[1], 1);
  if (quiet) posix_spawn_file_actions_addopen(&files, 2, "/dev/null", O_WRONLY, 0);
  sigfillset(&set);
  sigdelset(&set, SIGKILL);
  sigdelset(&set, SIGSTOP);
  posix_spawnattr_setsigdefault(&attr, &set);
  sigemptyset(&set);
  posix_spawnattr_setsigmask(&attr, &set);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
  failed = posix_spawn(&pid, argv[0], &files, &attr, argv, env) != 0;
  posix_spawn_file_actions_destroy(&files);
  posix_spawnattr_destroy(&attr);
  if (in || out) {
    close(p[in ? 0 : 1]);
    if (!failed) result = exchange(p[in ? 1 : 0], in, out, size, end);
    close(p[in ? 1 : 0]);
  }
  if (failed) return -1;
  for (;;) {
    pid_t got = waitpid(pid, &status, WNOHANG);
    if (got == pid) break;
    if (got < 0 && errno != EINTR) return -1;
    if (milliseconds() >= end) kill(pid, SIGKILL);
    nap();
  }
  return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? result : -1;
}
#define RUN(...) run_with((char *[]){__VA_ARGS__, NULL}, NULL, NULL, 0, 0)
#define QUIET(...) run_with((char *[]){__VA_ARGS__, NULL}, NULL, NULL, 0, 1)

/* ---- Reading the route table ---- */

/* `net` holds the first 32 bits of an IPv6 network and `six` all of it. `usable` is 0 for a route that refuses packets,
   `scoped` 1 for one that serves only sockets bound to its interface. */
struct seen { struct range range; unsigned index; int usable, scoped, refuses, ours, family; uint32_t table, metric, source; uint8_t six[16]; };
typedef void (*visit)(void *arg, const struct seen *s);

static int device_name(int tun, char name[IFNAMSIZ]) {
  memset(name, 0, IFNAMSIZ);
#if defined(__APPLE__)
  socklen_t n = IFNAMSIZ;
  return tun < 0 ? -1 : getsockopt(tun, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &n);
#else
  struct ifreq r;
  memset(&r, 0, sizeof r);
  if (tun < 0 || ioctl(tun, TUNGETIFF, &r) < 0) return -1;
  memcpy(name, r.ifr_name, IFNAMSIZ - 1);
  return 0;
#endif
}

#if defined(__APPLE__)
static uint32_t prefix(const struct sockaddr *a, int family) {
  /* The kernel cuts trailing zeros off a mask, and gives it no family. */
  size_t at = family == AF_INET ? offsetof(struct sockaddr_in, sin_addr) : offsetof(struct sockaddr_in6, sin6_addr);
  uint32_t bits = 0;
  for (size_t i = at; i < a->sa_len; i++) for (int b = 7; b >= 0 && ((const uint8_t *)a)[i] >> b & 1; b--) bits++;
  return bits;
}

static int routes(int family, visit f, void *arg) {
  int mib[6] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};
  size_t n = 0;
  char *b = NULL;
  for (int i = 0;; i++) { /* the table can grow between the two calls */
    if (i == 5 || sysctl(mib, 6, NULL, &n, NULL, 0) < 0) return -1;
    n += n / 4 + 1024;
    if (!(b = malloc(n))) return -1;
    if (sysctl(mib, 6, b, &n, NULL, 0) == 0) break;
    free(b);
  }
  for (size_t at = 0; at + sizeof(struct rt_msghdr) <= n;) {
    struct rt_msghdr *m = (struct rt_msghdr *)(void *)(b + at);
    if (m->rtm_msglen < sizeof *m || m->rtm_msglen > n - at) break;
    const struct sockaddr *to = NULL, *bits = NULL;
    const char *p = (const char *)(m + 1), *end = b + at + m->rtm_msglen;
    for (int i = 0; i < RTAX_MAX && p < end; i++) {
      if (!(m->rtm_addrs & 1 << i)) continue;
      const struct sockaddr *a = (const struct sockaddr *)(const void *)p;
      if (i == RTAX_DST) to = a;
      if (i == RTAX_NETMASK) bits = a;
      p += a->sa_len ? (a->sa_len + 3u) & ~3u : 4;
    }
    at += m->rtm_msglen;
    if (!to || to->sa_family != family || m->rtm_flags & (RTF_LLINFO | RTF_WASCLONED | RTF_LOCAL | RTF_BROADCAST | RTF_MULTICAST)) continue;
    struct seen s = {.index = m->rtm_index, .usable = !(m->rtm_flags & (RTF_REJECT | RTF_BLACKHOLE)), .scoped = !!(m->rtm_flags & RTF_IFSCOPE)};
    memcpy(&s.range.net, (const char *)to + (family == AF_INET ? offsetof(struct sockaddr_in, sin_addr) : offsetof(struct sockaddr_in6, sin6_addr)), 4);
    s.range.net = ntohl(s.range.net);
    if (family == AF_INET6) memcpy(s.six, &((const struct sockaddr_in6 *)(const void *)to)->sin6_addr, 16);
    s.range.bits = m->rtm_flags & RTF_HOST ? (family == AF_INET ? 32 : 128) : bits ? prefix(bits, family) : 0;
    f(arg, &s);
  }
  free(b);
  return 0;
}
#else
enum { PROTOCOL = 98 }; /* marks routes as ours */
typedef void (*message)(void *arg, const struct nlmsghdr *h);

/* Asks the kernel for all routes or rules of a family. */
static int dump(int type, int family, message f, void *arg) {
  struct { struct nlmsghdr h; struct rtmsg r; } q;
  static uint32_t b[16384];
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE), result = -1;
  if (fd < 0) return -1;
  memset(&q, 0, sizeof q);
  q.h.nlmsg_len = sizeof q;
  q.h.nlmsg_type = (unsigned short)type;
  q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  q.r.rtm_family = (unsigned char)family;
  if (send(fd, &q, sizeof q, 0) != sizeof q) goto done;
  for (;;) {
    ssize_t got = recv(fd, b, sizeof b, 0);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) goto done;
    int n = (int)got;
    for (struct nlmsghdr *h = (struct nlmsghdr *)b; n > 0 && NLMSG_OK(h, (uint32_t)n); h = NLMSG_NEXT(h, n)) {
      if (h->nlmsg_type == NLMSG_DONE) { result = 0; goto done; }
      if (h->nlmsg_type == NLMSG_ERROR) goto done;
      f(arg, h);
    }
  }
done:
  close(fd);
  return result;
}

static uint32_t value(const struct rtattr *a) {
  uint32_t v = 0;
  if (RTA_PAYLOAD(a) >= 4) memcpy(&v, RTA_DATA(a), 4);
  return v;
}

struct reader { visit f; void *arg; };
static void read_route(void *arg, const struct nlmsghdr *h) {
  struct reader *to = arg;
  struct rtmsg *r = NLMSG_DATA(h);
  if (h->nlmsg_type != RTM_NEWROUTE || r->rtm_flags & RTM_F_CLONED) return;
  struct seen s = {.range = {0, r->rtm_dst_len}, .usable = r->rtm_type == RTN_UNICAST, .refuses = r->rtm_type == RTN_UNREACHABLE,
                   .family = r->rtm_family, .table = r->rtm_table, .ours = r->rtm_protocol == PROTOCOL};
  struct rtattr *paths = NULL;
  int left = (int)RTM_PAYLOAD(h);
  for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, left); a = RTA_NEXT(a, left)) {
    if (a->rta_type == RTA_DST) s.range.net = ntohl(value(a));
    if (a->rta_type == RTA_DST && r->rtm_family == AF_INET6 && RTA_PAYLOAD(a) == 16) memcpy(s.six, RTA_DATA(a), 16);
    if (a->rta_type == RTA_OIF) s.index = value(a);
    if (a->rta_type == RTA_TABLE) s.table = value(a);
    if (a->rta_type == RTA_PRIORITY) s.metric = value(a);
    if (a->rta_type == RTA_PREFSRC && r->rtm_family == AF_INET) s.source = ntohl(value(a));
    if (a->rta_type == RTA_MULTIPATH) paths = a;
  }
  if (s.table == RT_TABLE_LOCAL) return;
  if (!paths) { to->f(to->arg, &s); return; }
  left = (int)RTA_PAYLOAD(paths);
  for (struct rtnexthop *p = RTA_DATA(paths); left >= (int)sizeof *p && RTNH_OK(p, left); left -= (int)RTNH_ALIGN(p->rtnh_len), p = RTNH_NEXT(p)) {
    s.index = (unsigned)p->rtnh_ifindex;
    to->f(to->arg, &s);
  }
}
static int routes(int family, visit f, void *arg) {
  struct reader to = {f, arg};
  return dump(RTM_GETROUTE, family, read_route, &to);
}
#endif

struct ranges { uint32_t *out; size_t n, max; unsigned skip; };

/* Adds a range, unless a wider one is there, and removes the ranges inside it. */
static void add_range(struct ranges *a, struct range r) {
  r.net &= mask(r.bits);
  uint32_t top = r.net >> 24;
  if (r.bits <= 2) return; /* default routes, also in halves or quarters */
  if (top == 0 || top == 127 || top >= 224 || r.net >> 16 == 0xa9fe) return;
  size_t kept = 0;
  for (size_t i = 0; i < a->n; i++) if (within(r, a->out[2 * i], a->out[2 * i + 1])) return;
  for (size_t i = 0; i < a->n; i++) {
    struct range o = {a->out[2 * i], a->out[2 * i + 1]};
    if (within(o, r.net, r.bits)) continue;
    a->out[2 * kept] = o.net;
    a->out[2 * kept++ + 1] = o.bits;
  }
  a->n = kept;
  if (a->n == a->max) return;
  a->out[2 * a->n] = r.net;
  a->out[2 * a->n++ + 1] = r.bits;
}
static void see_range(void *arg, const struct seen *s) {
  struct ranges *a = arg;
  if (s->usable && (!a->skip || s->index != a->skip)) add_range(a, s->range);
}

int bm_system_ranges(int tun, uint32_t *out, size_t n) {
  char name[IFNAMSIZ];
  struct ifaddrs *all, *i;
  struct ranges a = {out, 0, n / 2, 0};
  if (device_name(tun, name) == 0) a.skip = if_nametoindex(name); else name[0] = 0;
  if (getifaddrs(&all) == 0) {
    for (i = all; i; i = i->ifa_next) {
      if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || strcmp(i->ifa_name, name) == 0) continue;
      uint32_t bits = 32, m = i->ifa_netmask ? ntohl(((struct sockaddr_in *)(void *)i->ifa_netmask)->sin_addr.s_addr) : 0xffffffffu;
      while (bits && !(m & 1)) { m >>= 1; bits--; }
      add_range(&a, (struct range){ntohl(((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr), bits ? bits : 32});
    }
    freeifaddrs(all);
  }
  (void)routes(AF_INET, see_range, &a);
  return (int)a.n;
}

int bm_system_addresses(uint32_t *out, size_t n) {
  struct ifaddrs *all, *i;
  size_t count = 0;
  if (getifaddrs(&all) < 0) return 0;
  for (i = all; i && count < n; i = i->ifa_next) {
    if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_UP) || i->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) continue;
    out[count++] = ntohl(((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr);
  }
  freeifaddrs(all);
  return (int)count;
}

static int say_once(int *said, const char *format, ...) {
  va_list a;
  if (*said) return 0;
  *said = 1;
  va_start(a, format);
  vdprintf(2, format, a);
  va_end(a);
  return 0;
}

static int good_name(const char *s) {
  /* iptables reads "+" at the end as any name, and options start with "-". */
  for (const char *c = s; *c; c++)
    if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || (c > s && strchr("-_.", *c)))) return 0;
  return *s != 0;
}

#if defined(__APPLE__)
/* ---- macOS ---- */

#define ROUTE "/sbin/route", "-q", "-n"
/* The halves refuse packets, also after the device is gone. The quarters, which are more specific,
   lead into the device. So no route that refuses packets is ever replaced. */
static const struct range halves[] = {{0, 1}, {0x80000000u, 1}};
static const struct range quarters[] = {{0, 2}, {0x40000000u, 2}, {0x80000000u, 2}, {0xc0000000u, 2}};
static char *half6(int i) { return i ? "8000::/1" : "::/1"; }

/* Looks for a route to exactly `range` on the interface `index`, or one that refuses packets for 0. */
struct find { struct range range; unsigned index; int found; };
static void see_find(void *arg, const struct seen *s) {
  struct find *a = arg;
  if (s->range.net != a->range.net || s->range.bits != a->range.bits || s->scoped) return;
  if (a->index ? s->usable && s->index == a->index : !s->usable) a->found = 1;
}
static int find_route(int family, struct range r, unsigned index) {
  struct find a = {r, index, 0};
  (void)routes(family, see_find, &a);
  return a.found;
}

static void find_programs(void) {}

static int address_add(uint32_t ip) {
  char *a = ip_text(ip);
  address_own = 1;
  return RUN("/sbin/ifconfig", dev, "inet", a, a, "netmask", "255.255.255.255", "mtu", text("%d", MTU), "up");
}
static void address_drop(uint32_t ip) { (void)QUIET("/sbin/ifconfig", dev, "inet", ip_text(ip), "delete"); }

/* `route` can end with 0 after a failure, so the table decides. */
static int route_add(struct range r) {
  if (find_route(AF_INET, r, dev_index)) return 0;
  (void)RUN(ROUTE, "add", "-inet", range_text(r), "-interface", dev);
  return find_route(AF_INET, r, dev_index) ? 0 : -1;
}
static void route_drop(struct range r) { (void)QUIET(ROUTE, "delete", "-inet", range_text(r), "-interface", dev); }

struct find6 { struct net6 net; int found; };
static void see_find6(void *arg, const struct seen *s) {
  struct find6 *a = arg;
  if (s->range.bits == 48 && !s->scoped && s->usable && s->index == dev_index && memcmp(s->six, a->net.b, 6) == 0) a->found = 1;
}
static int find_route6(struct net6 n) {
  struct find6 a = {n, 0};
  (void)routes(AF_INET6, see_find6, &a);
  return a.found;
}
static int route6_add(struct net6 n) {
  if (find_route6(n)) return 0;
  (void)RUN(ROUTE, "add", "-inet6", net6_text(n), "-interface", dev);
  return find_route6(n) ? 0 : -1;
}
static void route6_drop(struct net6 n) { (void)QUIET(ROUTE, "delete", "-inet6", net6_text(n), "-interface", dev); }

static int address6_apply(void) {
  char a[INET6_ADDRSTRLEN];
  struct net6 n;
  int result = 0;
  if (memcmp(now.address6, want.address6, 16) != 0 && now.address6[0]) {
    memcpy(n.b, now.address6, 6);
    route6_drop(n);
    (void)QUIET("/sbin/ifconfig", dev, "inet6", (char *)inet_ntop(AF_INET6, now.address6, a, sizeof a), "delete");
    memset(now.address6, 0, 16);
  }
  if (want.address6[0]) {
    if (!now.address6[0]) {
      if (RUN("/sbin/ifconfig", dev, "inet6", (char *)inet_ntop(AF_INET6, want.address6, a, sizeof a), "prefixlen", "128", "alias") < 0) return -1;
      memcpy(now.address6, want.address6, 16);
    }
    memcpy(n.b, want.address6, 6);
    if (route6_add(n) < 0) result = -1;
  }
  for (size_t i = now.routes6; i-- > 0;) {
    int wanted = 0;
    for (size_t k = 0; k < want.routes6; k++) wanted |= memcmp(&now.route6[i], &want.route6[k], sizeof now.route6[i]) == 0;
    if (wanted) continue;
    route6_drop(now.route6[i]);
    now.route6[i] = now.route6[--now.routes6];
  }
  for (size_t i = 0; i < want.routes6; i++) {
    int applied = 0;
    for (size_t k = 0; k < now.routes6; k++) applied |= memcmp(&now.route6[k], &want.route6[i], sizeof now.route6[k]) == 0;
    if (applied) continue;
    if (route6_add(want.route6[i]) < 0) { result = -1; continue; }
    now.route6[now.routes6++] = want.route6[i];
  }
  return result;
}

static int block(int i) {
  if (!find_route(AF_INET6, halves[i], 0)) (void)RUN(ROUTE, "add", "-inet6", half6(i), "::1", "-reject");
  if (!find_route(AF_INET, halves[i], 0)) (void)RUN(ROUTE, "add", "-inet", range_text(halves[i]), "127.0.0.1", "-reject");
  return find_route(AF_INET6, halves[i], 0) && find_route(AF_INET, halves[i], 0) ? 0 : -1;
}

/* A public route that is more specific than ours takes its traffic past the device. */
static void see_other(void *arg, const struct seen *s) {
  struct seen *found = arg;
  if (s->usable && !s->scoped && s->index != dev_index && s->range.bits > 1 && is_public(s->range)) *found = *s;
}
static int nothing_else(void) {
  static struct range said;
  struct seen s = {.index = 0};
  char name[IFNAMSIZ];
  (void)routes(AF_INET, see_other, &s);
  if (!s.usable) { memset(&said, 0, sizeof said); return 0; }
  if (memcmp(&said, &s.range, sizeof said) != 0)
    dprintf(2, "the route to %s on %s takes traffic past the exit: remove it\n", range_text(s.range), if_indextoname(s.index, name) ? name : "another interface");
  said = s.range;
  return -1;
}

static int exit_on(void) {
  int result = 0;
  for (int i = 0; i < 2; i++) if (block(i) < 0) result = -1;
  for (int i = 0; i < 4; i++) {
    if (want.address && !closing) { if (route_add(quarters[i]) < 0) result = -1; }
    else if (find_route(AF_INET, quarters[i], dev_index)) route_drop(quarters[i]);
  }
  return nothing_else() < 0 ? -1 : result;
}

static void see_quarter(void *arg, const struct seen *s) {
  if (s->usable && !s->scoped && s->range.bits == 2 && s->index != dev_index) *(int *)arg = 1;
}
/* Leaves the block to another mesh that has an exit. */
static int exit_off(void) {
  int other = 0, result = 0;
  if (dev_index) for (int i = 0; i < 4; i++) if (find_route(AF_INET, quarters[i], dev_index)) route_drop(quarters[i]);
  (void)routes(AF_INET, see_quarter, &other);
  if (other) return 0;
  for (int i = 0; i < 2; i++) {
    if (find_route(AF_INET, halves[i], 0)) (void)QUIET(ROUTE, "delete", "-inet", range_text(halves[i]), "127.0.0.1", "-reject");
    if (find_route(AF_INET6, halves[i], 0)) (void)QUIET(ROUTE, "delete", "-inet6", half6(i), "::1", "-reject");
    if (find_route(AF_INET, halves[i], 0) || find_route(AF_INET6, halves[i], 0)) result = -1;
  }
  return result;
}

/* One file per domain in this folder, which only its owner may write to. */
static const char *resolver = "/etc/resolver";
#define MARK "# Written by mesh for "

static int resolver_open(int make) {
  struct stat s;
  if (make) (void)mkdir(resolver, 0755);
  int d = open(resolver, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (d >= 0 && (fstat(d, &s) < 0 || s.st_uid != geteuid() || s.st_mode & 022)) { close(d); return -1; }
  return d;
}

/* 1 when the file has our mark for this device or for one that is gone, 2 for another running mesh,
   0 for any other file, -1 when there is none. */
static int ours(int d, const char *name) {
  char b[128];
  struct stat s;
  int f = openat(d, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (f < 0) return errno == ENOENT ? -1 : 0;
  ssize_t n = fstat(f, &s) == 0 && S_ISREG(s.st_mode) ? read(f, b, sizeof b - 1) : 0;
  close(f);
  b[n > 0 ? n : 0] = 0;
  if (strncmp(b, MARK, sizeof MARK - 1) != 0) return 0;
  char *of = b + sizeof MARK - 1;
  of[strcspn(of, "\n")] = 0;
  return strcmp(of, dev) == 0 || if_nametoindex(of) == 0 ? 1 : 2;
}

/* The first name is this mesh itself. Another one that a running mesh already has stays there. */
static int resolver_write(int d, const char *name, uint32_t ip, int first) {
  char b[128];
  int whose = ours(d, name);
  if (whose == 2 && !first) return 0;
  if (whose == 0 || whose == 2) {
    dprintf(2, "%s/%s was %s and stays as it is\n", resolver, name, whose ? "written by another mesh" : "not written by mesh");
    return -1;
  }
  int n = snprintf(b, sizeof b, MARK "%s\nnameserver %s\n", dev, ip_text(ip));
  char *part = text(".mesh-%s", dev);
  (void)unlinkat(d, part, 0);
  int f = openat(d, part, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
  if (f < 0) return -1;
  int ok = write(f, b, (size_t)n) == n && fchmod(f, 0644) == 0;
  if (close(f) < 0 || !ok || renameat(d, part, d, name) < 0) { (void)unlinkat(d, part, 0); return -1; }
  return 0;
}

/* Calls for each name in a list with one space between names. */
static int each_name(const char *s, int d, uint32_t ip) {
  char name[256];
  int result = 0;
  for (int first = 1; *s; first = 0) {
    size_t n = strcspn(s, " ");
    memcpy(name, s, n);
    name[n] = 0;
    if (ip) { if (resolver_write(d, name, ip, first) < 0) result = -1; }
    else if (ours(d, name) == 1) (void)unlinkat(d, name, 0);
    s += n + (s[n] == ' ');
  }
  return result;
}
static void dns_off(void) {
  int d = resolver_open(0);
  if (d < 0) return;
  (void)each_name(now.names, d, 0);
  close(d);
}
static int dns_on(const char *names) {
  int d = resolver_open(1);
  if (d < 0) return -1;
  int result = each_name(names, d, want.dns);
  close(d);
  return result;
}
static void choose_names(char *names) { memcpy(names, want.names, sizeof want.names); }

/* Removes the files of an earlier run that did not end properly. Its device took its routes with it,
   except those that refuse packets, which stay until the first state is applied. */
static void remove_stale(void) {
  int d = resolver_open(0), copy = d < 0 ? -1 : dup(d);
  DIR *all = copy < 0 ? NULL : fdopendir(copy);
  if (all) {
    for (struct dirent *e; (e = readdir(all));) if (ours(d, e->d_name) == 1) (void)unlinkat(d, e->d_name, 0);
    closedir(all);
  }
  if (d >= 0) close(d);
}

static int wanted_route(struct range r) {
  for (size_t i = 0; i < want.routes; i++) if (memcmp(&want.route[i], &r, sizeof r) == 0) return 1;
  return 0;
}
static int applied_route(struct range r) {
  for (size_t i = 0; i < now.routes; i++) if (memcmp(&now.route[i], &r, sizeof r) == 0) return 1;
  return 0;
}

/* Makes the system match `want`. Only what succeeded goes into `now`, so the rest is tried again. */
static int apply(void) {
  static int address_ok, said;
  int result = 0, moved = want.address != now.address;
  for (size_t i = now.routes; i-- > 0;) {
    if (!moved && wanted_route(now.route[i])) continue;
    route_drop(now.route[i]);
    now.route[i] = now.route[--now.routes];
  }
  if (moved && address_own) address_drop(now.address);
  if (moved) address_ok = address_own = 0;
  now.address = want.address;
  if (want.address && !address_ok) {
    address_ok = address_add(want.address) == 0;
    if (!address_ok) result = -1;
  }
  for (size_t i = 0; i < want.routes; i++) {
    if (applied_route(want.route[i])) continue;
    if (route_add(want.route[i]) < 0) { result = -1; continue; }
    now.route[now.routes++] = want.route[i];
  }
  if (want.exit) { now.exit = 1; if (exit_on() < 0) result = -1; }
  /* A fresh helper cannot tell which mesh left a block behind. */
  else if (now.exit) { now.exit = 0; if (exit_off() < 0) { now.exit = 1; result = -1; } }
  if (address6_apply() < 0) result = -1;
  if (apply_dns() < 0) result = -1;
  if (want.forwards || want.forwards6) {
    say_once(&said, "a gateway needs Linux: this system does not pass packets on\n");
    result = -1;
  }
  return result;
}
static int own_block(void) { return find_route(AF_INET, halves[0], 0); }
static int remove_blocks(void) { return exit_off(); }
static void wait_text(int fd) { (void)fd; }
static void forget(void) {}
#else
/* ---- Linux ---- */

/* Every device has its own tables and rules, so that several meshes can run on one system. The rules
   for mesh ranges come first, then for each exit a pair of numbers: private ranges that the main
   table knows, and behind them everything else that has no mark. */
#define MARK 0x626d
#define TABLES 0x626d0000u  /* + index: the routes of a mesh */
#define EXITS 0x646d0000u   /* + index: the default route of its exit */
#define LAST 0x00ffffffu
#define SETTINGS "/proc/sys/net/ipv4/conf/"
#define SETTINGS6 "/proc/sys/net/ipv6/conf/"
enum { MESH_RULE = 10000, EXIT_RULE = 10100, OUTS = 64, NEEDS = 256, OUTPUT = 1 << 20 };
static char *iptables[2], *iptables_restore[2], *resolvectl; /* for IPv4 and IPv6 */
static int old_mtu, old_up, link_changed;   /* the device before the first change */
static char output[OUTPUT];

static char *program(const char *name) {
  static const char *const folders[] = {"/usr/sbin", "/sbin", "/usr/bin", "/bin"};
  static char all[8][64];
  static int next;
  for (int i = 0; i < 4; i++) {
    snprintf(all[next], sizeof all[0], "%s/%s", folders[i], name);
    if (access(all[next], X_OK) == 0) return all[next++];
  }
  return NULL;
}
static void open_state(void);
static void find_programs(void) {
  iptables[0] = program("iptables");
  iptables_restore[0] = program("iptables-restore");
  iptables[1] = program("ip6tables");
  iptables_restore[1] = program("ip6tables-restore");
  /* resolved uses interface indices in its own network namespace. A nested
     namespace can reuse the index of the host's default interface. */
  struct stat init_net, self_net;
  resolvectl = stat("/proc/1/ns/net", &init_net) == 0 &&
               stat("/proc/self/ns/net", &self_net) == 0 &&
               init_net.st_dev == self_net.st_dev && init_net.st_ino == self_net.st_ino
               ? program("resolvectl") : NULL;
  open_state();
}

/* ---- Linux: what the kernel has now ---- */

/* No padding, so that two rules can be compared as bytes. `other` is 1 for a selector we never use. */
struct rule {
  uint8_t family, action, inverted, bits, other, zero[3];
  uint8_t to[16];
  uint32_t mark, pref, table, suppress;
};
static struct {
  struct rule *rule;
  struct seen *route;           /* only routes of our tables, and ours in the main table */
  size_t rules, rule_room, routes, route_room, outs;
  unsigned out[OUTS];           /* interfaces with routes to public addresses, in order */
  int lost;
} real;

static unsigned index_in(uint32_t base, uint32_t table) { return table > base && table <= base + LAST ? table - base : 0; }
static unsigned index_of(uint32_t table) { return index_in(TABLES, table) ? index_in(TABLES, table) : index_in(EXITS, table); }

/* Makes room for one more entry. */
static int room(void **all, size_t n, size_t *max, size_t size) {
  if (n < *max) return 1;
  void *more = realloc(*all, (*max * 2 + 64) * size);
  if (!more) { real.lost = 1; return 0; }
  *all = more;
  *max = *max * 2 + 64;
  return 1;
}

static void see_rule(void *arg, const struct nlmsghdr *h) {
  struct fib_rule_hdr *f = NLMSG_DATA(h);
  struct rule r;
  uint32_t mask = 0;
  (void)arg;
  if (h->nlmsg_type != RTM_NEWRULE || (f->family != AF_INET && f->family != AF_INET6)) return;
  memset(&r, 0, sizeof r);
  r.family = f->family;
  r.action = f->action;
  r.inverted = !!(f->flags & FIB_RULE_INVERT);
  r.bits = f->dst_len;
  r.other = f->src_len || f->tos;
  r.table = f->table;
  r.suppress = 0xffffffffu;
  int left = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof *f));
  for (struct rtattr *a = (struct rtattr *)(void *)((char *)f + NLMSG_ALIGN(sizeof *f)); RTA_OK(a, left); a = RTA_NEXT(a, left))
    switch (a->rta_type) {
    case FRA_DST: memcpy(r.to, RTA_DATA(a), RTA_PAYLOAD(a) < 16 ? RTA_PAYLOAD(a) : 16); break;
    case FRA_PRIORITY: r.pref = value(a); break;
    case FRA_FWMARK: r.mark = value(a); break;
    case FRA_FWMASK: mask = value(a); break;
    case FRA_TABLE: r.table = value(a); break;
    case FRA_SUPPRESS_PREFIXLEN: r.suppress = value(a); break;
    case FRA_UNSPEC: case FRA_PAD: case FRA_PROTOCOL: break;
    default: r.other = 1;
    }
  if (r.mark && mask != 0xffffffffu) r.other = 1;
  if (room((void **)&real.rule, real.rules, &real.rule_room, sizeof r)) real.rule[real.rules++] = r;
}

static void see_out(unsigned index) {
  size_t at = 0;
  while (at < real.outs && real.out[at] < index) at++;
  if (real.outs == OUTS || (at < real.outs && real.out[at] == index)) return;
  memmove(real.out + at + 1, real.out + at, (real.outs++ - at) * sizeof *real.out);
  real.out[at] = index;
}
static void see_route(void *arg, const struct seen *s) {
  (void)arg;
  if (index_of(s->table) || (s->ours && s->table == RT_TABLE_MAIN && (s->refuses || s->family == AF_INET6))) {
    if (room((void **)&real.route, real.routes, &real.route_room, sizeof *s)) real.route[real.routes++] = *s;
  } else if (s->family == AF_INET && s->usable && s->index && is_public(s->range)) see_out(s->index);
}

static int has_ipv6(void) { return access("/proc/net/if_inet6", F_OK) == 0; }

/* Reads all rules and routes. */
static int look(void) {
  real.rules = real.routes = real.outs = 0;
  real.lost = 0;
  int result = dump(RTM_GETRULE, AF_INET, see_rule, NULL) < 0 || routes(AF_INET, see_route, NULL) < 0 ? -1 : 0;
  if (has_ipv6()) { (void)dump(RTM_GETRULE, AF_INET6, see_rule, NULL); (void)routes(AF_INET6, see_route, NULL); }
  return real.lost ? -1 : result;
}

static int has_rule(const struct rule *r) {
  for (size_t i = 0; i < real.rules; i++) if (memcmp(&real.rule[i], r, sizeof *r) == 0) return 1;
  return 0;
}

/* The interface that the system would use for one address, 0 for none. */
static unsigned lookup(uint32_t to, int *type) {
  struct { struct nlmsghdr h; struct rtmsg r; struct rtattr a; uint32_t to; } q;
  static uint32_t b[2048];
  unsigned index = 0;
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  *type = RTN_UNREACHABLE;
  if (fd < 0) return 0;
  memset(&q, 0, sizeof q);
  q.h.nlmsg_len = sizeof q;
  q.h.nlmsg_type = RTM_GETROUTE;
  q.h.nlmsg_flags = NLM_F_REQUEST;
  q.r.rtm_family = AF_INET;
  q.r.rtm_dst_len = 32;
  q.a.rta_type = RTA_DST;
  q.a.rta_len = RTA_LENGTH(4);
  q.to = htonl(to);
  ssize_t n = send(fd, &q, sizeof q, 0) == sizeof q ? recv(fd, b, sizeof b, 0) : -1;
  close(fd);
  struct nlmsghdr *h = (struct nlmsghdr *)b;
  if (n <= 0 || !NLMSG_OK(h, (uint32_t)n) || h->nlmsg_type != RTM_NEWROUTE) return 0;
  struct rtmsg *r = NLMSG_DATA(h);
  int left = (int)RTM_PAYLOAD(h);
  *type = r->rtm_type;
  for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, left); a = RTA_NEXT(a, left)) if (a->rta_type == RTA_OIF) index = value(a);
  return index;
}

/* The interface that leads to a range. Its first addresses can belong to this system itself. */
static unsigned leads_to(struct range r) {
  unsigned index = 0;
  uint32_t first = r.bits < 31, count = r.bits == 32 ? 1 : r.bits == 31 ? 2 : r.bits == 30 ? 2 : 4;
  for (uint32_t i = first; i < first + count; i++) {
    int type;
    index = lookup(r.net + i, &type);
    if (type == RTN_UNICAST) return index;
  }
  return index;
}

/* ---- Linux: the state that outlives a helper ---- */

/* /run/blood-mesh has one file per helper, locked while it runs. It has its device (i NAME), and lists the interfaces that must
   forward (n NAME INDEX, index 0 for src_valid_mark, or for IPv6 on the whole system with the name 6) and the domains it serves (d NAME). One more file
   per network namespace lists the settings that meshes switched on (NAME INDEX GLOBAL). */
struct need { char name[IFNAMSIZ]; unsigned index, global; };
struct needs { size_t n; struct need at[NEEDS]; };
static struct needs mine, changed;
static int state = -1, own_file = -1;
static unsigned long space; /* the network namespace */

static void open_state(void) {
  struct stat s;
  int run = open("/run", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (run < 0) return;
  (void)mkdirat(run, "blood-mesh", 0700);
  state = openat(run, "blood-mesh", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  close(run);
  if (state >= 0 && (fstat(state, &s) < 0 || s.st_uid != 0 || s.st_mode & 077 || stat("/proc/self/ns/net", &s) < 0)) { close(state); state = -1; }
  space = (unsigned long)s.st_ino;
}
static char *file_name(unsigned index) { return text("%lu-%u", space, index); }
static int open_file(const char *name, int flags) { return state < 0 ? -1 : openat(state, name, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600); }

/* Only one helper at a time changes shared settings or the order of chains. Closing it unlocks. */
static int lock(void) {
  int f = open_file("lock", O_RDWR | O_CREAT);
  while (f >= 0 && flock(f, LOCK_EX) < 0 && errno == EINTR) {}
  return f;
}
static void unlock(int f) { if (f >= 0) close(f); }

static void open_own(void) {
  struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
  int f = lock();
  own_file = open_file(file_name(dev_index), O_RDWR | O_CREAT);
  if (own_file >= 0 && fcntl(own_file, F_OFD_SETLK, &l) < 0) { close(own_file); own_file = -1; }
  if (own_file >= 0 && ftruncate(own_file, 0) < 0) {}
  unlock(f);
}

/* Whether the helper of a device runs. Without its file, the device decides. */
static int alive(unsigned index) {
  char name[IFNAMSIZ];
  struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
  if (index == dev_index) return 1;
  int f = open_file(file_name(index), O_RDWR);
  if (f < 0) return if_indextoname(index, name) != NULL;
  int locked = fcntl(f, F_OFD_GETLK, &l) < 0 || l.l_type != F_UNLCK;
  close(f);
  return locked;
}

/* Calls f(kind, name, index, first) for each line in the files of other running meshes. */
typedef void (*line)(void *arg, char kind, const char *name, unsigned index, int first);
static void each_other(line f, void *arg) {
  int copy = state < 0 ? -1 : openat(state, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  DIR *all = copy < 0 ? NULL : fdopendir(copy);
  if (!all) { if (copy >= 0) close(copy); return; }
  for (struct dirent *e; (e = readdir(all));) {
    unsigned long in;
    unsigned index;
    char kind, name[256];
    if (sscanf(e->d_name, "%lu-%u", &in, &index) != 2 || strcmp(e->d_name, file_name(index)) != 0 || in != space || index == dev_index || !alive(index)) continue;
    int d = open_file(e->d_name, O_RDONLY);
    FILE *s = d < 0 ? NULL : fdopen(d, "r");
    if (!s) { if (d >= 0) close(d); continue; }
    for (int first = 1; fscanf(s, " %c %255s %u", &kind, name, &index) == 3;) {
      f(arg, kind, name, index, kind == 'd' && first);
      if (kind == 'd') first = 0;
    }
    fclose(s);
  }
  closedir(all);
}

/* Writes the file of this helper when its content changed. */
static int write_own(const char *names) {
  static char *last;
  char *b = NULL;
  size_t n = 0;
  if (own_file < 0) return -1;
  FILE *f = open_memstream(&b, &n);
  if (!f) return -1;
  fprintf(f, "i %s 0\n", dev);
  for (size_t i = 0; i < mine.n; i++) fprintf(f, "n %s %u\n", mine.at[i].name, mine.at[i].index);
  for (const char *s = names; *s;) {
    int len = (int)strcspn(s, " ");
    fprintf(f, "d %.*s 0\n", len, s);
    s += len + (s[len] == ' ');
  }
  if (fclose(f) != 0) { free(b); return -1; }
  if (last && strcmp(b, last) == 0) { free(b); return 0; }
  int ok = ftruncate(own_file, 0) == 0 && pwrite(own_file, b, n, 0) == (ssize_t)n;
  free(last);
  last = ok ? b : NULL;
  if (!ok) free(b);
  return ok ? 0 : -1;
}

/* ---- Linux: settings ---- */

/* Settings with the values 0 and 1. Written directly, so `sysctl` is not needed. */
static int setting(const char *path) {
  char c = 0;
  int f = open(path, O_RDONLY | O_CLOEXEC);
  if (f < 0) return -1;
  ssize_t n = read(f, &c, 1);
  close(f);
  return n == 1 ? c - '0' : -1;
}
static int change(const char *path, const char *value) {
  int f = open(path, O_WRONLY | O_CLOEXEC);
  if (f < 0) return -1;
  ssize_t n = write(f, value, 1);
  return close(f) == 0 && n == 1 ? 0 : -1;
}
static const char *path_of(const struct need *n) {
  static char path[96];
  if (n->index) snprintf(path, sizeof path, SETTINGS "%s/forwarding", n->name);
  else if (strcmp(n->name, "6") == 0) snprintf(path, sizeof path, SETTINGS6 "all/forwarding");
  else snprintf(path, sizeof path, SETTINGS "all/src_valid_mark");
  return path;
}

/* IPv6 has one switch for the whole system, which also changes every interface: one that forwards takes no
   addresses and routes from routers any more. So the interfaces get their own values back. While the switch
   moves, the value 2 keeps the routes that routers gave. */
static int change6(const char *value) {
  struct { char name[IFNAMSIZ], forwards[2]; int accepts; } all[256];
  size_t n = 0;
  DIR *d = opendir(SETTINGS6);
  if (!d) return -1;
  for (struct dirent *e; n < 256 && (e = readdir(d));) {
    if (e->d_name[0] == '.' || strcmp(e->d_name, "all") == 0 || strlen(e->d_name) >= IFNAMSIZ) continue;
    int forwards = setting(text(SETTINGS6 "%s/forwarding", e->d_name)), accepts = setting(text(SETTINGS6 "%s/accept_ra", e->d_name));
    if (forwards < 0) continue;
    strcpy(all[n].name, e->d_name);
    snprintf(all[n].forwards, sizeof all[n].forwards, "%d", forwards != 0);
    all[n++].accepts = accepts == 1;
  }
  closedir(d);
  for (size_t i = 0; i < n; i++) if (all[i].accepts) (void)change(text(SETTINGS6 "%s/accept_ra", all[i].name), "2");
  int result = change(SETTINGS6 "all/forwarding", value);
  for (size_t i = 0; i < n; i++) {
    (void)change(text(SETTINGS6 "%s/forwarding", all[i].name), all[i].forwards);
    if (all[i].accepts) (void)change(text(SETTINGS6 "%s/accept_ra", all[i].name), "1");
  }
  return result;
}
static int change_need(const struct need *n, const char *value) {
  return !n->index && strcmp(n->name, "6") == 0 ? change6(value) : change(path_of(n), value);
}

static struct need *find_need(struct needs *all, const char *name, unsigned index) {
  for (size_t i = 0; i < all->n; i++) if (all->at[i].index == index && strcmp(all->at[i].name, name) == 0) return &all->at[i];
  return NULL;
}
static void add_need(struct needs *all, const char *name, unsigned index, unsigned global) {
  if (all->n == NEEDS || find_need(all, name, index)) return;
  struct need *n = &all->at[all->n++];
  memset(n, 0, sizeof *n);
  snprintf(n->name, sizeof n->name, "%s", name);
  n->index = index;
  n->global = global;
}

static unsigned global_forwarding(void) { return setting(SETTINGS "all/forwarding") == 1; }

/* Reads which settings are on because of us. An interface that is gone does not count, nor one that
   somebody switched on for all interfaces after us. */
static void read_changed(void) {
  struct need n;
  unsigned global = global_forwarding();
  int d = open_file(text("%lu-changed", space), O_RDONLY);
  FILE *f = d < 0 ? NULL : fdopen(d, "r");
  changed.n = 0;
  if (!f) { if (d >= 0) close(d); return; }
  while (fscanf(f, " %15s %u %u", n.name, &n.index, &n.global) == 3)
    if (!n.index || (if_nametoindex(n.name) == n.index && !(global && !n.global))) add_need(&changed, n.name, n.index, n.global);
  fclose(f);
}
static int write_changed(void) {
  char *name = text("%lu-changed", space), *part = text("%lu-part", space);
  if (state < 0) return -1;
  if (changed.n == 0) return unlinkat(state, name, 0) == 0 || errno == ENOENT ? 0 : -1;
  (void)unlinkat(state, part, 0);
  int d = open_file(part, O_WRONLY | O_CREAT | O_EXCL);
  FILE *f = d < 0 ? NULL : fdopen(d, "w");
  if (!f) { if (d >= 0) close(d); return -1; }
  for (size_t i = 0; i < changed.n; i++) fprintf(f, "%s %u %u\n", changed.at[i].name, changed.at[i].index, changed.at[i].global);
  return fclose(f) == 0 && renameat(state, part, state, name) == 0 ? 0 : -1;
}

static void see_need(void *arg, char kind, const char *name, unsigned index, int first) {
  (void)first;
  if (kind == 'n') add_need(arg, name, index, 0);
}
/* Takes back what no running mesh needs any more. */
static void settings_off(void) {
  static struct needs all;
  int f = lock();
  (void)write_own(now.names);
  read_changed();
  all = mine;
  each_other(see_need, &all);
  for (size_t i = changed.n; i-- > 0;) {
    if (find_need(&all, changed.at[i].name, changed.at[i].index)) continue;
    if (setting(path_of(&changed.at[i])) == 1) (void)change_need(&changed.at[i], "0");
    changed.at[i] = changed.at[--changed.n];
  }
  (void)write_changed();
  unlock(f);
}
/* Switches on what this mesh needs, after writing down that it was off. */
static int settings_on(void) {
  int result = 0, f = -1;
  for (size_t i = 0; i < mine.n; i++) {
    struct need *n = &mine.at[i];
    if (setting(path_of(n)) == 1) continue;
    if (f < 0) { f = lock(); read_changed(); }
    add_need(&changed, n->name, n->index, global_forwarding());
    if (!find_need(&changed, n->name, n->index) || write_changed() < 0 || own_file < 0 || change_need(n, "1") < 0) result = -1;
  }
  unlock(f);
  return result;
}

/* ---- Linux: address and routes ---- */

/* One change for the kernel, sent directly: small systems have no `ip`, or one without large table numbers. */
struct change { struct nlmsghdr h; char rest[256]; };
static void put(struct change *c, unsigned short type, const void *v, size_t n) {
  struct rtattr *a = (struct rtattr *)(void *)((char *)c + NLMSG_ALIGN(c->h.nlmsg_len));
  a->rta_type = type;
  a->rta_len = (unsigned short)RTA_LENGTH(n);
  memcpy(RTA_DATA(a), v, n);
  c->h.nlmsg_len = (uint32_t)(NLMSG_ALIGN(c->h.nlmsg_len) + RTA_SPACE(n));
}
static void put_number(struct change *c, unsigned short type, uint32_t v) { put(c, type, &v, sizeof v); }
static void begin(struct change *c, int type, int flags, const void *head, size_t n) {
  memset(c, 0, sizeof *c);
  c->h.nlmsg_type = (unsigned short)type;
  c->h.nlmsg_flags = (unsigned short)(NLM_F_REQUEST | NLM_F_ACK | flags);
  c->h.nlmsg_len = (uint32_t)NLMSG_LENGTH(n);
  memcpy(NLMSG_DATA(&c->h), head, n);
}
/* Returns 0 when the kernel accepted it. Says why not, except when something is taken away. */
static int finish_change(struct change *c, const char *what) {
  static uint32_t b[1024];
  struct nlmsghdr *h = (struct nlmsghdr *)b;
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE), error = EIO;
  ssize_t n = -1;
  if (fd >= 0 && send(fd, c, c->h.nlmsg_len, 0) == (ssize_t)c->h.nlmsg_len)
    do n = recv(fd, b, sizeof b, 0); while (n < 0 && errno == EINTR);
  if (fd >= 0) close(fd);
  if (n > 0 && NLMSG_OK(h, (uint32_t)n) && h->nlmsg_type == NLMSG_ERROR) error = -((struct nlmsgerr *)NLMSG_DATA(h))->error;
  if (error && what) dprintf(2, "the system refused %s: %s\n", what, strerror(error));
  return error ? -1 : 0;
}

static int address_change(int add, uint32_t a) {
  struct change c;
  uint32_t v = htonl(a);
  struct ifaddrmsg m = {.ifa_family = AF_INET, .ifa_prefixlen = 32, .ifa_index = dev_index};
  begin(&c, add ? RTM_NEWADDR : RTM_DELADDR, add ? NLM_F_CREATE | NLM_F_REPLACE : 0, &m, sizeof m);
  put(&c, IFA_LOCAL, &v, sizeof v);
  put(&c, IFA_ADDRESS, &v, sizeof v);
  return finish_change(&c, add ? text("the address %s", ip_text(a)) : NULL);
}

enum { DROP, ADD, REPLACE };
/* `r` is as the route table shows it. A route in one of our own tables is dropped whoever made it. */
static int route_change(int how, const struct seen *r) {
  struct change c;
  uint32_t to[4] = {htonl(r->range.net)}, source = htonl(r->source);
  if (r->six[0]) memcpy(to, r->six, 16);
  struct rtmsg m = {.rtm_family = (unsigned char)r->family, .rtm_dst_len = (unsigned char)r->range.bits, .rtm_table = RT_TABLE_UNSPEC,
                    .rtm_protocol = how != DROP || r->ours ? PROTOCOL : RTPROT_UNSPEC, .rtm_type = r->refuses ? RTN_UNREACHABLE : RTN_UNICAST,
                    .rtm_scope = how == DROP ? RT_SCOPE_NOWHERE : r->refuses ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK};
  begin(&c, how == DROP ? RTM_DELROUTE : RTM_NEWROUTE, how == DROP ? 0 : NLM_F_CREATE | (how == ADD ? NLM_F_EXCL : NLM_F_REPLACE), &m, sizeof m);
  if (r->range.bits) put(&c, RTA_DST, to, r->family == AF_INET ? 4 : 16);
  put_number(&c, RTA_TABLE, r->table);
  if (r->index && !r->refuses) put_number(&c, RTA_OIF, r->index);
  if (r->metric) put_number(&c, RTA_PRIORITY, r->metric);
  if (r->source && how != DROP) put(&c, RTA_PREFSRC, &source, sizeof source);
  return finish_change(&c, how == DROP ? NULL : r->family == AF_INET ? text("the route to %s", range_text(r->range)) : "an IPv6 route");
}
/* Removes every route of one of our tables. Returns whether there was one. */
static int empty_table(uint32_t table) {
  int some = 0;
  for (size_t i = 0; i < real.routes; i++) {
    struct seen r = real.route[i];
    if (r.table != table) continue;
    r.ours = 0;
    (void)route_change(DROP, &r);
    some = 1;
  }
  return some;
}

static int rule_change(int add, const struct rule *r) {
  struct change c;
  struct fib_rule_hdr m = {.family = r->family, .dst_len = r->bits, .action = r->action, .flags = r->inverted ? FIB_RULE_INVERT : 0};
  begin(&c, add ? RTM_NEWRULE : RTM_DELRULE, add ? NLM_F_CREATE | NLM_F_EXCL : 0, &m, sizeof m);
  put_number(&c, FRA_PRIORITY, r->pref);
  put_number(&c, FRA_TABLE, r->table);
  if (r->bits) put(&c, FRA_DST, r->to, r->family == AF_INET ? 4 : 16);
  if (r->mark) put_number(&c, FRA_FWMARK, r->mark);
  if (r->suppress != 0xffffffffu) put_number(&c, FRA_SUPPRESS_PREFIXLEN, r->suppress);
  return finish_change(&c, add ? text("the rule %u", r->pref) : NULL);
}

static int link_get(int *mtu, int *up) {
  struct ifreq r;
  int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), result = -1;
  if (s < 0) return -1;
  memset(&r, 0, sizeof r);
  memcpy(r.ifr_name, dev, IFNAMSIZ);
  if (ioctl(s, SIOCGIFMTU, &r) == 0) {
    *mtu = r.ifr_mtu;
    if (ioctl(s, SIOCGIFFLAGS, &r) == 0) { *up = !!(r.ifr_flags & IFF_UP); result = 0; }
  }
  close(s);
  return result;
}
static int link_set(int mtu, int up) {
  struct ifreq r;
  int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), result = -1;
  if (s < 0) return -1;
  memset(&r, 0, sizeof r);
  memcpy(r.ifr_name, dev, IFNAMSIZ);
  r.ifr_mtu = mtu;
  if (ioctl(s, SIOCSIFMTU, &r) == 0 && ioctl(s, SIOCGIFFLAGS, &r) == 0) {
    r.ifr_flags = (short)(up ? r.ifr_flags | IFF_UP : r.ifr_flags & ~IFF_UP);
    result = ioctl(s, SIOCSIFFLAGS, &r);
  }
  close(s);
  return result;
}
static void link_restore(void) {
  if (link_changed) (void)link_set(old_mtu, old_up);
  link_changed = 0;
}

static int has_address(uint32_t a) {
  struct ifaddrs *all, *i;
  int found = 0;
  if (getifaddrs(&all) < 0) return 0;
  for (i = all; i; i = i->ifa_next)
    if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && strcmp(i->ifa_name, dev) == 0 &&
        ntohl(((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr) == a) found = 1;
  freeifaddrs(all);
  return found;
}

/* Leaves an address alone that an administrator set, with whatever prefix it has. */
static int address_add(uint32_t a) {
  int mtu, up;
  if (!has_address(a)) {
    if (address_change(1, a) < 0) return -1;
    address_own = 1;
  }
  if (link_get(&mtu, &up) < 0) return -1;
  if (mtu == MTU && up) return 0;
  if (!link_changed) { old_mtu = mtu; old_up = up; }
  link_changed = 1;
  return link_set(MTU, 1);
}
static void address_drop(uint32_t a) { (void)address_change(0, a); }

/* The kernel adds the route to the /48 of the mesh with the address, and removes it with it. */
static int address6_change(int add, const uint8_t a[16]) {
  struct change c;
  struct ifaddrmsg m = {.ifa_family = AF_INET6, .ifa_prefixlen = 48, .ifa_flags = IFA_F_NODAD, .ifa_index = dev_index};
  begin(&c, add ? RTM_NEWADDR : RTM_DELADDR, add ? NLM_F_CREATE | NLM_F_REPLACE : 0, &m, sizeof m);
  put(&c, IFA_LOCAL, a, 16);
  put(&c, IFA_ADDRESS, a, 16);
  return finish_change(&c, add ? "the IPv6 address" : NULL);
}
static int has_address6(const uint8_t a[16]) {
  struct ifaddrs *all, *i;
  int found = 0;
  if (getifaddrs(&all) < 0) return 0;
  for (i = all; i; i = i->ifa_next)
    if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET6 && strcmp(i->ifa_name, dev) == 0 &&
        memcmp(&((struct sockaddr_in6 *)(void *)i->ifa_addr)->sin6_addr, a, 16) == 0) found = 1;
  freeifaddrs(all);
  return found;
}
/* Needs the link up. A system without IPv6 keeps its mesh over IPv4, which is no failure. */
static int address6_apply(void) {
  static int own, said;
  char path[96];
  if (memcmp(now.address6, want.address6, 16) != 0) {
    if (own) (void)address6_change(0, now.address6);
    own = 0;
    memcpy(now.address6, want.address6, 16);
  }
  if (!want.address6[0] || has_address6(want.address6)) return 0;
  snprintf(path, sizeof path, "/proc/sys/net/ipv6/conf/%s/disable_ipv6", dev);
  if (setting(path) != 0) {
    if (!said) dprintf(2, "IPv6 is off on this system, so the mesh uses IPv4 only\n");
    said = 1;
    return 0;
  }
  if (address6_change(1, want.address6) < 0) return -1;
  own = 1;
  return 0;
}

static struct rule make_rule(int family, uint32_t pref, uint32_t table) {
  struct rule r;
  memset(&r, 0, sizeof r);
  r.family = (uint8_t)family;
  r.action = FR_ACT_TO_TBL;
  r.pref = pref;
  r.table = table;
  r.suppress = 0xffffffffu;
  return r;
}

static int wanted_route(struct range r) {
  for (size_t i = 0; i < want.routes; i++) if (memcmp(&want.route[i], &r, sizeof r) == 0) return 1;
  return 0;
}
static int mesh_route(struct range r) {
  for (size_t i = 0; i < real.routes; i++) {
    struct seen *s = &real.route[i];
    if (s->table == TABLES + dev_index && s->usable && s->index == dev_index && s->source == want.address && s->metric == 0 &&
        memcmp(&s->range, &r, sizeof r) == 0) return 1;
  }
  return 0;
}
/* The routes of this mesh, in a table that is asked before the main table. */
static int mesh_routes(void) {
  int result = 0;
  uint32_t table = TABLES + dev_index;
  struct rule r = make_rule(AF_INET, MESH_RULE, table);
  if (!want.routes && has_rule(&r)) (void)rule_change(0, &r);
  for (size_t i = 0; i < real.routes; i++) {
    struct seen *s = &real.route[i];
    if (s->table == table && s->family == AF_INET && !wanted_route(s->range)) (void)route_change(DROP, s);
  }
  for (size_t i = 0; i < want.routes; i++) {
    if (mesh_route(want.route[i])) continue;
    struct seen r = {.range = want.route[i], .family = AF_INET, .index = dev_index, .table = table, .source = want.address};
    if (route_change(REPLACE, &r) < 0) result = -1;
  }
  if (want.routes && !has_rule(&r) && rule_change(1, &r) < 0) result = -1;
  return result;
}

/* The routes to other meshes behind a bridge. The device's number as the metric keeps two meshes apart that
   both lead there. */
static int routes6(void) {
  int result = 0, on = now.address6[0] && has_address6(now.address6);
  for (size_t k = 0; k < real.routes; k++) {
    struct seen *s = &real.route[k];
    int wanted = 0;
    if (s->family != AF_INET6 || s->table != RT_TABLE_MAIN || s->refuses || s->index != dev_index) continue;
    for (size_t i = 0; on && i < want.routes6; i++) wanted |= s->range.bits == 48 && memcmp(s->six, want.route6[i].b, 6) == 0;
    if (!wanted) (void)route_change(DROP, s);
  }
  for (size_t i = 0; on && i < want.routes6; i++) {
    struct seen r = {.range = {0, 48}, .family = AF_INET6, .index = dev_index, .ours = 1, .table = RT_TABLE_MAIN, .metric = 1024 + dev_index};
    int there = 0;
    memcpy(r.six, want.route6[i].b, 6);
    for (size_t k = 0; k < real.routes; k++) there |= real.route[k].family == AF_INET6 && real.route[k].index == dev_index && real.route[k].table == RT_TABLE_MAIN && memcmp(real.route[k].six, r.six, 16) == 0;
    if (!there && route_change(ADD, &r) < 0) result = -1;
  }
  return result;
}

/* ---- Linux: exit ---- */

static uint32_t exit_pref;
static int blocked; /* 1 when public traffic without a mark cannot leave outside the device */

/* The rules of one exit for one family, the one that catches everything last. Returns how many. */
static size_t exit_rules(int family, uint32_t pref, unsigned index, struct rule r[6]) {
  static const uint8_t near4[][5] = {{8, 10}, {12, 172, 16}, {16, 192, 168}, {10, 100, 64}, {16, 169, 254}};
  static const uint8_t near6[][3] = {{10, 0xfe, 0x80}, {7, 0xfc}, {8, 0xff}};
  size_t n = family == AF_INET ? 5 : 3;
  for (size_t i = 0; i < n; i++) {
    r[i] = make_rule(family, pref, RT_TABLE_MAIN);
    r[i].suppress = 0;
    r[i].bits = family == AF_INET ? near4[i][0] : near6[i][0];
    memcpy(r[i].to, family == AF_INET ? &near4[i][1] : &near6[i][1], 2);
  }
  r[n] = make_rule(family, pref + 1, EXITS + index);
  r[n].inverted = 1;
  r[n].mark = MARK;
  if (family == AF_INET6) r[n].action = FR_ACT_UNREACHABLE; /* the number of the table only says whose rule it is */
  return n + 1;
}
static uint32_t find_pref(unsigned index) {
  for (size_t i = 0; i < real.rules; i++) if (real.rule[i].table == EXITS + index && real.rule[i].pref) return real.rule[i].pref - 1;
  return 0;
}
/* The first two free numbers from a start that depends on the device. */
static uint32_t free_pref(void) {
  uint32_t first = EXIT_RULE + 2 * (dev_index % 10000);
  for (int again = 1; again && first < 32764;) {
    again = 0;
    for (size_t i = 0; i < real.rules; i++) if (real.rule[i].pref == first || real.rule[i].pref == first + 1) again = 1;
    if (again) first += 2;
  }
  return first;
}

/* When no rule can catch public traffic, the main table refuses it. The metric says whose route it is. */
static const struct { int family; struct range range; } walls[] = {
  {AF_INET, {0, 1}}, {AF_INET, {0x80000000u, 1}}, {AF_INET6, {0x20000000u, 3}}, {AF_INET6, {0x0064ff9bu, 96}} /* 64:ff9b::/96 */};
static int has_wall(int i, unsigned index) {
  for (size_t k = 0; k < real.routes; k++) {
    struct seen *s = &real.route[k];
    if (s->table == RT_TABLE_MAIN && s->family == walls[i].family && s->metric == index && memcmp(&s->range, &walls[i].range, sizeof s->range) == 0) return 1;
  }
  return 0;
}
static void set_walls(int family, unsigned index, int on) {
  for (int i = 0; i < 4; i++)
    if (walls[i].family == family && has_wall(i, index) != on) {
      struct seen r = {.range = walls[i].range, .family = family, .refuses = 1, .ours = 1, .table = RT_TABLE_MAIN, .metric = index};
      (void)route_change(on ? ADD : DROP, &r);
    }
}

/* Public traffic goes to a table that refuses packets when the device is not usable. Without an
   address, and at the end, only that part is there. */
static int exit_on(void) {
  struct seen wall = {.family = AF_INET, .refuses = 1, .table = EXITS + dev_index, .metric = 4000000000u};
  struct seen into = {.family = AF_INET, .index = dev_index, .table = EXITS + dev_index};
  int result = 0, refuse = 0, direct = 0, use = want.address && !closing, added = 0;
  struct rule r[6];
  for (size_t i = 0; i < real.routes; i++) {
    struct seen *s = &real.route[i];
    if (s->table != EXITS + dev_index || s->range.bits) continue;
    if (s->refuses) refuse = 1; else if (s->usable && s->index == dev_index) direct = 1;
  }
  if (!refuse && route_change(REPLACE, &wall) < 0) result = -1;
  if (use && !direct && route_change(REPLACE, &into) < 0) result = -1;
  if (!use && direct) (void)route_change(DROP, &into);
  if (!exit_pref) exit_pref = find_pref(dev_index);
  if (!exit_pref) exit_pref = free_pref();
  for (int family = AF_INET;; family = AF_INET6) {
    size_t n = exit_rules(family, exit_pref, dev_index, r);
    for (size_t i = 0; i < n; i++) if (!has_rule(&r[i])) { added = 1; (void)rule_change(1, &r[i]); }
    if (family == AF_INET6 || !has_ipv6()) break;
  }
  if (added && look() < 0) result = -1;
  blocked = 1;
  for (int family = AF_INET;; family = AF_INET6) {
    size_t n = exit_rules(family, exit_pref, dev_index, r);
    for (size_t i = 0; i < n; i++) if (!has_rule(&r[i])) result = -1;
    int caught = has_rule(&r[n - 1]);
    set_walls(family, dev_index, !caught);
    if (!caught) blocked = 0;
    if (family == AF_INET6 || !has_ipv6()) break;
  }
  if (blocked) return result;
  /* The walls also keep the traffic inside, so an older block is not needed any more. */
  if (look() < 0) return -1;
  blocked = 1;
  for (int i = 0; i < 4; i++) {
    size_t n = exit_rules(walls[i].family, exit_pref, dev_index, r);
    if (walls[i].family == AF_INET6 && !has_ipv6()) continue;
    if (!has_rule(&r[n - 1]) && !has_wall(i, dev_index)) blocked = 0;
  }
  return -1;
}

/* Removes the rules, the table and the walls of one exit. */
static int lift(unsigned index) {
  struct rule r[6];
  int flush, left = 0;
  uint32_t pref = index == dev_index && exit_pref ? exit_pref : find_pref(index);
  for (int family = AF_INET; pref; family = AF_INET6) {
    for (size_t i = exit_rules(family, pref, index, r); i-- > 0;) if (has_rule(&r[i])) { (void)rule_change(0, &r[i]); left = 1; }
    if (family == AF_INET6) break;
  }
  flush = empty_table(EXITS + index);
  for (int i = 0; i < 4; i++) if (has_wall(i, index)) left = 1;
  set_walls(AF_INET, index, 0);
  set_walls(AF_INET6, index, 0);
  if (!left && !flush) return 0;
  if (look() < 0 || find_pref(index)) return -1;
  for (int i = 0; i < 4; i++) if (has_wall(i, index)) return -1;
  return 0;
}
static int exit_off(void) {
  int result = lift(dev_index);
  if (result == 0) exit_pref = 0;
  blocked = 0;
  return result;
}

/* Whether a block is left from a mesh that does not run any more, and is ours to lift: a new mesh takes
   over only from one whose device had the same name, so that it never opens what another one closed.
   Without a device, for bm_system_unblock, all are. */
static int is_stale(unsigned index) {
  char name[IFNAMSIZ] = "";
  if (!index || alive(index)) return 0;
  if (!dev_index) return 1;
  int d = open_file(file_name(index), O_RDONLY);
  FILE *f = d < 0 ? NULL : fdopen(d, "r");
  if (!f) { if (d >= 0) close(d); return 0; }
  int same = fscanf(f, "i %15s", name) == 1 && strcmp(name, dev) == 0;
  fclose(f);
  return same;
}
/* The device of such a block, 0 for none. */
static unsigned stale_block(void) {
  unsigned index;
  for (size_t i = 0; i < real.rules; i++) if (is_stale(index = index_in(EXITS, real.rule[i].table))) return index;
  for (size_t i = 0; i < real.routes; i++) {
    struct seen *s = &real.route[i];
    index = s->table == RT_TABLE_MAIN ? (s->refuses ? s->metric : 0) : index_in(EXITS, s->table);
    if (is_stale(index)) return index;
  }
  return 0;
}
static int remove_blocks(void) {
  unsigned index;
  if (look() < 0) return -1;
  while ((index = stale_block())) {
    if (lift(index) < 0 || stale_block() == index) return -1;
    if (state >= 0) (void)unlinkat(state, file_name(index), 0);
  }
  return 0;
}
static int own_block(void) { return look() == 0 && find_pref(dev_index); }

/* ---- Linux: names ---- */

static void dns_off(void) { if (resolvectl) (void)QUIET(resolvectl, "revert", dev); }
static int dns_on(const char *list) {
  static int said;
  static char names[TEXT + LINES], *argv[TEXT / 7 + 8];
  size_t n = 0;
  if (!resolvectl || QUIET(resolvectl, "status", dev) < 0)
    return say_once(&said, "systemd-resolved is not running: configure %s by hand as the name server for names under %s\n", ip_text(want.dns), list);
  argv[n++] = resolvectl;
  argv[n++] = "domain";
  argv[n++] = dev;
  char *to = names;
  for (const char *s = list; *s;) { /* "~" sends the names here without searching the domain */
    size_t len = strcspn(s, " ");
    if (to + len + 2 > names + sizeof names) return -1;
    argv[n++] = to;
    *to++ = '~';
    memcpy(to, s, len);
    to += len;
    *to++ = 0;
    s += len + (s[len] == ' ');
  }
  argv[n] = NULL;
  /* The domains come first: a link with a server and no domains is asked for every name. */
  if (run_with(argv, NULL, NULL, 0, 0) == 0 && RUN(resolvectl, "dns", dev, ip_text(want.dns)) == 0) return 0;
  dns_off();
  return -1;
}

struct holder { const char *name; int held, first; };
static void see_name(void *arg, char kind, const char *name, unsigned index, int first) {
  struct holder *h = arg;
  (void)index;
  if (kind == 'd' && strcasecmp(name, h->name) == 0) { h->held = 1; h->first |= first; }
}
static int in_list(const char *list, const char *name) {
  for (size_t n; *list; list += n + (list[n] == ' ')) {
    n = strcspn(list, " ");
    if (n == strlen(name) && strncasecmp(list, name, n) == 0) return 1;
  }
  return 0;
}
/* The first name is this mesh itself. Another one stays with the mesh that already has it. */
static void choose_names(char *names) {
  char name[256], *to = names;
  for (const char *s = want.names; *s;) {
    size_t n = strcspn(s, " ");
    struct holder h = {name, 0, 0};
    memcpy(name, s, n);
    name[n] = 0;
    s += n + (s[n] == ' ');
    if (to > names) {
      each_other(see_name, &h);
      if (h.first || (h.held && !in_list(now.names, name))) continue;
      *to++ = ' ';
    }
    memcpy(to, name, n);
    to += n;
  }
  *to = 0;
}

/* ---- Linux: forwarding ---- */

struct chain { const char *from, *kind, *after; };
/* `applied` is what we wrote, `seen` how iptables shows it. */
static struct table { const char *name; struct chain chain[2]; char *applied, *seen; int six; } tables[] = {
  /* All chains that accept come before all that drop, so the order of several meshes does not matter. */
  {"filter", {{"FORWARD", "fwd", NULL}, {"FORWARD", "end", "fwd"}}, NULL, NULL, 0},
  {"nat", {{"POSTROUTING", "nat", NULL}, {NULL, NULL, NULL}}, NULL, NULL, 0},
  {"mangle", {{"PREROUTING", "in", NULL}, {"POSTROUTING", "out", NULL}}, NULL, NULL, 0},
  {"filter", {{"FORWARD", "fwd", NULL}, {"FORWARD", "end", "fwd"}}, NULL, NULL, 1}};
enum { TABLE_COUNT = 4 };

/* Finds our jump in the output of `iptables -S FROM`. Returns 1 when it is there once and before all
   rules of others. `count` is how often it is there, `place` the number it should get. */
static int find_jump(const struct chain *c, const char *list, int *count, int *place) {
  char own[64], other[64], same[64], lead[64];
  int good = 0, foreign = 0;
  snprintf(own, sizeof own, "-A %s -j bm-%s-%s\n", c->from, c->kind, dev);
  snprintf(other, sizeof other, "-A %s -j bm-%s-%s\n", c->from, c->after ? c->after : c->kind, dev);
  snprintf(same, sizeof same, "-A %s -j bm-%s-", c->from, c->kind);
  snprintf(lead, sizeof lead, "-A %s -j bm-%s-", c->from, c->after ? c->after : c->kind);
  *count = 0;
  *place = c->after ? 2 : 1;
  for (const char *s = list; *s; s += strcspn(s, "\n"), s += *s == '\n') {
    if (strncmp(s, "-A ", 3) != 0) continue;
    if (strncmp(s, own, strlen(own)) == 0) { ++*count; good = !foreign; continue; }
    int first = c->after && strncmp(s, lead, strlen(lead)) == 0;
    if (first && *count) good = 0;
    if (first && !foreign && strncmp(s, other, strlen(other)) != 0) ++*place;
    if (!first && strncmp(s, same, strlen(same)) != 0) foreign = 1;
  }
  return good && *count == 1;
}
static int list_chain(const struct table *t, const char *chain) {
  return run_with((char *[]){iptables[t->six], "-w", "5", "-t", (char *)t->name, "-S", (char *)chain, NULL}, NULL, output, sizeof output, 1);
}

/* The rules of our chains as iptables shows them, NULL when a chain or a jump is not as it should be. */
static char *read_chains(const struct table *t) {
  char *b = NULL;
  size_t n = 0;
  int ok = 1, count, place;
  FILE *f = open_memstream(&b, &n);
  if (!f) return NULL;
  for (int i = 0; ok && i < 2 && t->chain[i].kind; i++) {
    ok = list_chain(t, text("bm-%s-%s", t->chain[i].kind, dev)) == 0;
    fputs(output, f);
    ok = ok && list_chain(t, t->chain[i].from) == 0 && find_jump(&t->chain[i], output, &count, &place);
  }
  if (fclose(f) == 0 && ok) return b;
  free(b);
  return NULL;
}

static void chain_drop(const struct table *of, const struct chain *c, const char *name) {
  char *chain = text("bm-%s-%s", c->kind, name), *t = (char *)of->name, *tool = iptables[of->six];
  if (!tool || QUIET(tool, "-w", "5", "-t", t, "-F", chain) < 0) return;
  for (int i = 0; i < 8 && QUIET(tool, "-w", "5", "-t", t, "-D", (char *)c->from, "-j", chain) == 0; i++) {}
  (void)QUIET(tool, "-w", "5", "-t", t, "-X", chain);
}
static void table_drop(struct table *t) {
  if (t->applied) for (int i = 0; i < 2 && t->chain[i].kind; i++) chain_drop(t, &t->chain[i], dev);
  free(t->applied);
  free(t->seen);
  t->applied = t->seen = NULL;
}

/* One transaction replaces all our rules of a table, so approved connections do not break. */
static int table_write(struct table *t, const char *rules) {
  char *b = NULL;
  size_t n = 0;
  int ok = 1, held = lock();
  FILE *f = open_memstream(&b, &n);
  if (!f) { unlock(held); return -1; }
  fprintf(f, "*%s\n", t->name);
  for (int i = 0; i < 2 && t->chain[i].kind; i++) fprintf(f, ":bm-%s-%s - [0:0]\n", t->chain[i].kind, dev);
  for (int i = 0; i < 2 && t->chain[i].kind; i++) {
    const struct chain *c = &t->chain[i];
    int count, place;
    (void)list_chain(t, c->from);
    if (find_jump(c, output, &count, &place)) continue;
    while (count-- > 0) fprintf(f, "-D %s -j bm-%s-%s\n", c->from, c->kind, dev);
    fprintf(f, "-I %s %d -j bm-%s-%s\n", c->from, place, c->kind, dev);
  }
  fprintf(f, "%sCOMMIT\n", rules);
  ok = fclose(f) == 0 && run_with((char *[]){iptables_restore[t->six], "--noflush", "-w", "5", NULL}, b, NULL, 0, 0) == 0;
  free(b);
  free(t->applied);
  free(t->seen);
  t->applied = strdup(rules);
  t->seen = ok ? read_chains(t) : NULL;
  unlock(held);
  return t->applied && t->seen ? 0 : -1;
}

/* `rules` is NULL when the table needs nothing from us. `deep` compares with the real chains. */
static int table_set(struct table *t, const char *rules, int deep) {
  if (!rules) { table_drop(t); return 0; }
  if (t->applied && t->seen && strcmp(t->applied, rules) == 0) {
    if (!deep) return 0;
    char *real_ones = read_chains(t);
    int same = real_ones && strcmp(real_ones, t->seen) == 0;
    free(real_ones);
    if (same) return 0;
  }
  return table_write(t, rules);
}

static char via[LINES][IFNAMSIZ], via6[LINES][IFNAMSIZ]; /* the interface of each forward, empty while there is none */
static char outs[OUTS][IFNAMSIZ];
static size_t out_count;

static int is_mesh(unsigned index) {
  for (size_t i = 0; i < real.rules; i++) if (index_of(real.rule[i].table) == index) return 1;
  return index == dev_index;
}
/* The device of the mesh with these addresses, when it runs on this system. */
static unsigned mesh_of(struct net6 n) {
  struct ifaddrs *all, *i;
  unsigned found = 0;
  if (getifaddrs(&all) < 0) return 0;
  for (i = all; i; i = i->ifa_next) {
    if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET6 || memcmp(&((struct sockaddr_in6 *)(void *)i->ifa_addr)->sin6_addr, n.b, 6) != 0) continue;
    unsigned index = if_nametoindex(i->ifa_name);
    if (index && index != dev_index && is_mesh(index) && good_name(i->ifa_name)) found = index;
  }
  freeifaddrs(all);
  return found;
}
static int interface(unsigned index, char name[IFNAMSIZ]) {
  if (index && if_indextoname(index, name) && good_name(name)) { add_need(&mine, name, index, 0); return 1; }
  name[0] = 0;
  return 0;
}

/* Decides through which interface each forward goes. Returns -1 when one is refused. */
static int choose_interfaces(void) {
  int result = 0, exits = 0, some = 0;
  out_count = 0;
  for (size_t i = 0; i < want.forwards; i++) {
    struct forward *w = &want.forward[i];
    unsigned index = 0;
    via[i][0] = 0;
    if (w->kind == EXIT) { exits = 1; continue; }
    index = leads_to(w->to);
    if (index && is_mesh(index)) { result = -1; index = 0; }
    some |= interface(index, via[i]);
  }
  for (size_t i = 0; exits && i < real.outs; i++) if (!is_mesh(real.out[i])) out_count += (size_t)interface(real.out[i], outs[out_count]);
  if (some || out_count) add_need(&mine, dev, dev_index, 0);
  for (size_t i = 0; i < want.forwards6; i++) {
    unsigned index = mesh_of(want.forward6[i].to);
    if (!index || !if_indextoname(index, via6[i])) via6[i][0] = 0;
    if (via6[i][0]) add_need(&mine, "6", 0, 0);
  }
  return result;
}

#define ESTABLISHED "-m conntrack --ctstate ESTABLISHED,RELATED"
#define NEW "-m conntrack ! --ctstate ESTABLISHED,RELATED"
/* What may pass. */
static void write_accept(FILE *f) {
  static const char *const closed[] = {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"};
  for (size_t i = 0; i < want.forwards; i++) {
    struct forward *w = &want.forward[i];
    if (w->kind != NAT || !via[i][0]) continue;
    char *from = range_text(w->from), *to = range_text(w->to);
    fprintf(f, "-A bm-fwd-%s -i %s -o %s -s %s -d %s -j ACCEPT\n", dev, dev, via[i], from, to);
    fprintf(f, "-A bm-fwd-%s -i %s -o %s -s %s -d %s " ESTABLISHED " -j ACCEPT\n", dev, via[i], dev, to, from);
  }
  for (size_t i = 0; i < want.forwards; i++) {
    struct forward *w = &want.forward[i];
    if (w->kind != EXIT) continue;
    char *from = range_text(w->from);
    for (size_t k = 0; k < sizeof closed / sizeof *closed; k++) fprintf(f, "-A bm-fwd-%s -i %s -s %s -d %s -j RETURN\n", dev, dev, from, closed[k]);
    for (size_t k = 0; k < out_count; k++) {
      fprintf(f, "-A bm-fwd-%s -i %s -o %s -s %s -j ACCEPT\n", dev, dev, outs[k], from);
      fprintf(f, "-A bm-fwd-%s -i %s -o %s -d %s " ESTABLISHED " -j ACCEPT\n", dev, outs[k], dev, from);
    }
  }
}
/* What must not pass, whatever the system's own policy is. */
static void write_drop(FILE *f) {
  char private[5][24];
  for (size_t k = 0; k < 4; k++) snprintf(private[k], sizeof private[k], "%s", range_text(private_ranges[k]));
  snprintf(private[4], sizeof private[4], "169.254.0.0/16");
  for (size_t i = 0; i < want.forwards; i++) {
    struct forward *w = &want.forward[i];
    char *from = range_text(w->from), *to = range_text(w->to);
    if (w->kind != EXIT) {
      fprintf(f, "-A bm-end-%s -i %s -s %s -d %s -j DROP\n", dev, dev, from, to);
      fprintf(f, "-A bm-end-%s -o %s -s %s -d %s -j DROP\n", dev, dev, to, from);
    }
    /* Members come out of the device, so nobody else has their addresses. */
    fprintf(f, "-A bm-end-%s -o %s -s %s -j DROP\n", dev, dev, from);
  }
  for (size_t i = 0; i < want.routes; i++) fprintf(f, "-A bm-end-%s -o %s -s %s -j DROP\n", dev, dev, range_text(want.route[i]));
  for (size_t i = 0; i < real.routes; i++) {
    unsigned index = index_in(TABLES, real.route[i].table);
    if (index && index != dev_index && real.route[i].usable && real.route[i].index == index)
      fprintf(f, "-A bm-end-%s -o %s -s %s -j DROP\n", dev, dev, range_text(real.route[i].range));
  }
  /* Interfaces that forward only because of us pass nothing else. */
  for (size_t i = 0; i < mine.n; i++)
    if (mine.at[i].index && (setting(path_of(&mine.at[i])) != 1 || find_need(&changed, mine.at[i].name, mine.at[i].index)))
      fprintf(f, "-A bm-end-%s -i %s -j DROP\n", dev, mine.at[i].name);
  fprintf(f, "-A bm-end-%s -i %s " NEW " -j DROP\n", dev, dev);
  for (size_t i = 0; i < want.forwards; i++) {
    struct forward *w = &want.forward[i];
    if (w->kind != EXIT) continue;
    char *from = range_text(w->from);
    for (size_t k = 0; k < 5; k++) fprintf(f, "-A bm-end-%s -i %s -s %s -d %s -j RETURN\n", dev, dev, from, private[k]);
    fprintf(f, "-A bm-end-%s -i %s -s %s -j DROP\n", dev, dev, from);
    for (size_t k = 0; k < 5; k++) fprintf(f, "-A bm-end-%s -o %s -s %s -d %s -j RETURN\n", dev, dev, private[k], from);
    fprintf(f, "-A bm-end-%s -o %s -d %s -j DROP\n", dev, dev, from);
  }
}
static void write_filter(FILE *f) { write_accept(f); write_drop(f); }
static void write_nat(FILE *f) {
  for (size_t i = 0; i < want.forwards; i++) {
    struct forward *w = &want.forward[i];
    if (w->kind == NAT && via[i][0]) fprintf(f, "-A bm-nat-%s -s %s -d %s -o %s -j MASQUERADE\n", dev, range_text(w->from), range_text(w->to), via[i]);
  }
  for (size_t i = 0; i < want.forwards; i++) {
    if (want.forward[i].kind != EXIT) continue;
    for (size_t k = 0; k < out_count; k++) fprintf(f, "-A bm-nat-%s -s %s -o %s -j MASQUERADE\n", dev, range_text(want.forward[i].from), outs[k]);
  }
}
/* Between two meshes on this system. Nothing else passes into or out of the device over IPv6, and nothing at
   all when this system forwards IPv6 only because of us. */
static void write_filter6(FILE *f) {
  for (size_t i = 0; i < want.forwards6; i++) {
    char *from = net6_text(want.forward6[i].from), *to = net6_text(want.forward6[i].to);
    if (!via6[i][0]) continue;
    fprintf(f, "-A bm-fwd-%s -i %s -o %s -s %s -d %s -j ACCEPT\n", dev, dev, via6[i], from, to);
    fprintf(f, "-A bm-fwd-%s -i %s -o %s -s %s -d %s -j ACCEPT\n", dev, via6[i], dev, to, from);
  }
  fprintf(f, "-A bm-end-%s -i %s -j DROP\n-A bm-end-%s -o %s -j DROP\n", dev, dev, dev, dev);
  if (find_need(&mine, "6", 0) && (setting(SETTINGS6 "all/forwarding") != 1 || find_need(&changed, "6", 0))) fprintf(f, "-A bm-end-%s -j DROP\n", dev);
}
/* With a strict reverse path filter the kernel drops the server's packets, because their way back
   leads into the device. The connection's mark says that they came for a marked socket. */
static void write_marks(FILE *f) {
  fprintf(f, "-A bm-in-%s -p udp -m connmark --mark %d -j MARK --set-mark %d\n", dev, MARK, MARK);
  fprintf(f, "-A bm-out-%s -p udp -m mark --mark %d -j CONNMARK --set-mark %d\n", dev, MARK, MARK);
}

static int write_table(int i, void (*writer)(FILE *), int deep) {
  char *rules = NULL;
  size_t n = 0;
  FILE *f = writer ? open_memstream(&rules, &n) : NULL;
  if (writer && !f) return -1;
  if (f) writer(f);
  int result = f && fclose(f) != 0 ? -1 : table_set(&tables[i], rules, deep);
  free(rules);
  return result;
}

static int filters_paths(void) {
  return tables[2].applied || setting(SETTINGS "all/rp_filter") == 1 || setting(SETTINGS "default/rp_filter") == 1;
}
/* Rules are there before an interface starts to forward, and go after it has stopped. */
static int firewall(int deep) {
  int result = 0, marks = want.exit && !closing, forwards = want.forwards > 0, six = want.forwards6 > 0;
  mine.n = 0;
  if (marks) add_need(&mine, "-", 0, 0);
  if ((forwards || six) && choose_interfaces() < 0) result = -1;
  settings_off();
  if (write_table(0, forwards ? write_filter : NULL, deep) < 0 || write_table(1, forwards ? write_nat : NULL, deep) < 0 || write_table(3, six ? write_filter6 : NULL, deep) < 0) {
    mine.n = 0;
    if (marks) add_need(&mine, "-", 0, 0);
    settings_off();
    table_drop(&tables[0]);
    table_drop(&tables[1]);
    table_drop(&tables[3]);
    result = -1;
  }
  if (settings_on() < 0) result = -1;
  if (write_table(2, marks && filters_paths() ? write_marks : NULL, deep) < 0) result = -1;
  return result;
}

/* Makes the system match `want`, and does nothing where it already does. */
static int apply_all(int deep) {
  int result = 0;
  uint32_t old = address_own && now.address != want.address ? now.address : 0;
  if (now.address != want.address) address_own = 0;
  now.address = want.address;
  if (want.address && address_add(want.address) < 0) result = -1;
  if (address6_apply() < 0) result = -1;
  if (look() < 0 || mesh_routes() < 0 || routes6() < 0) result = -1;
  if ((want.exit ? exit_on() : exit_off()) < 0) result = -1;
  if (old) address_drop(old); /* after the new routes, because the last address takes all routes with it */
  if (apply_dns() < 0) result = -1;
  if (look() < 0 || firewall(deep) < 0) result = -1;
  if (!want.address) link_restore();
  return result;
}

static int lifted;             /* 1 after the blocks of earlier runs were taken away */
static long checked, listed;   /* when the state and the chains were last compared */
static int apply(void) {
  int result = apply_all(1);
  if (!lifted && !closing && (blocked || !want.exit)) lifted = remove_blocks() == 0;
  checked = listed = milliseconds();
  return result;
}

/* A socket that says when somebody changes links, addresses, routes, rules or forwarding. */
static int watch(void) {
  struct sockaddr_nl a;
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
  memset(&a, 0, sizeof a);
  a.nl_family = AF_NETLINK;
  a.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE | RTMGRP_IPV4_RULE |
                1u << (RTNLGRP_IPV6_RULE - 1) | 1u << (RTNLGRP_IPV4_NETCONF - 1) | 1u << (RTNLGRP_IPV6_NETCONF - 1);
  if (fd >= 0 && bind(fd, (struct sockaddr *)(void *)&a, sizeof a) < 0) { close(fd); return -1; }
  return fd;
}

/* Returns when there is a text to read. Until then it restores what others changed: at most once a
   second after an event, and for chains, which have no events, every 10 seconds. */
static void wait_text(int fd) {
  static int events = -2, dirty;
  static char b[8192];
  if (events == -2) events = watch();
  for (;;) {
    struct pollfd p[2] = {{fd, POLLIN, 0}, {events, POLLIN, 0}};
    int chains = tables[0].applied || tables[2].applied || tables[3].applied;
    long t = milliseconds(), next = checked + 1000;
    if (chains && (!dirty || listed + 10000 < next)) next = listed + 10000;
    (void)poll(p, 2, !started || (!dirty && !chains) ? -1 : next > t ? (int)(next - t) : 0);
    if (p[0].revents) return;
    if (p[1].revents) {
      ssize_t n;
      while ((n = recv(events, b, sizeof b, MSG_DONTWAIT)) > 0 || (n < 0 && errno == ENOBUFS)) {}
      if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) { close(events); events = watch(); }
      dirty = 1;
    }
    t = milliseconds();
    int deep = chains && t >= listed + 10000;
    if (!started || (!deep && !(dirty && t >= checked + 1000))) continue;
    dirty = 0;
    (void)apply_all(deep);
    checked = milliseconds();
    if (deep) listed = checked;
  }
}

/* Removes the chains of devices that are gone, and those of this one. */
static void remove_chains(void) {
  for (int t = 0; t < TABLE_COUNT; t++) {
    if (!iptables[tables[t].six]) continue;
    char *all = strdup(run_with((char *[]){iptables[tables[t].six], "-w", "5", "-t", (char *)tables[t].name, "-S", NULL}, NULL, output, sizeof output, 1) < 0 ? "" : output);
    for (char *s = all, *next; s && *s; s = next) {
      next = s + strcspn(s, "\n");
      if (*next) *next++ = 0;
      for (int i = 0; i < 2 && tables[t].chain[i].kind; i++) {
        char *start = text("-N bm-%s-", tables[t].chain[i].kind), *name = s + strlen(start);
        if (strncmp(s, start, strlen(start)) == 0 && good_name(name) && (strcmp(name, dev) == 0 || !if_nametoindex(name)))
          chain_drop(&tables[t], &tables[t].chain[i], name);
      }
    }
    free(all);
  }
}
/* Removes what an earlier run left when its helper was killed too, except blocks. */
static void remove_stale(void) {
  if (dev_index) open_own();
  settings_off();
  remove_chains();
  if (look() < 0) return;
  for (size_t i = 0; i < real.rules; i++) {
    unsigned index = index_in(TABLES, real.rule[i].table);
    if (!index || (index != dev_index && alive(index))) continue;
    (void)rule_change(0, &real.rule[i]);
    (void)empty_table(TABLES + index);
  }
}
/* The file stays when a block does, and says that its mesh does not run. */
static void forget(void) {
  int f = lock();
  if (state >= 0 && !own_block()) (void)unlinkat(state, file_name(dev_index), 0);
  unlock(f);
}
#endif

/* ---- The helper ---- */

static int apply_dns(void) {
  static char names[TEXT];
  choose_names(names);
  if (want.dns == now.dns && strcmp(names, now.names) == 0) return 0;
  if (now.dns) dns_off();
  now.dns = 0;
  now.names[0] = 0;
  if (!want.dns) return 0;
  /* Also after a failure, so that files which were written get removed. */
  memcpy(now.names, names, sizeof now.names);
  if (dns_on(names) == 0) { now.dns = want.dns; return 0; }
  dns_off();
  now.names[0] = 0;
  return -1;
}

/* Returns 0 after exactly `n` bytes, -1 at the end of the stream or after an error. */
static int read_all(int fd, void *b, size_t n) {
  for (char *p = b; n > 0;) {
    ssize_t k = read(fd, p, n);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return -1;
    p += k;
    n -= (size_t)k;
  }
  return 0;
}
static int write_all(int fd, const void *b, size_t n) {
#ifdef MSG_NOSIGNAL
  int flags = MSG_NOSIGNAL;
#else
  int flags = 0;
#endif
  for (const char *p = b; n > 0;) {
    ssize_t k = send(fd, p, n, flags);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return -1;
    p += k;
    n -= (size_t)k;
  }
  return 0;
}

/* Closes every descriptor except the error output and the two given ones. */
static void close_others(int a, int b) {
  DIR *all = opendir("/dev/fd");
  if (!all) { for (int i = 0; i < 65536; i++) if (i != 2 && i != a && i != b) close(i); return; }
  int list[1024], n;
  do { /* closing while reading the folder can skip entries */
    n = 0;
    rewinddir(all);
    for (struct dirent *e; n < 1024 && (e = readdir(all));) {
      int fd = e->d_name[0] == '.' ? -1 : atoi(e->d_name);
      if (fd >= 0 && fd != 2 && fd != a && fd != b && fd != dirfd(all)) list[n++] = fd;
    }
    for (int i = 0; i < n; i++) close(list[i]);
  } while (n == 1024);
  closedir(all);
}

/* Leaves the terminal and every file of the caller, except the given descriptors. */
static void detach(int a, int b) {
  static const int ignored[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGPIPE, SIGUSR1, SIGUSR2, SIGALRM, SIGTSTP};
  int null;
  for (size_t i = 0; i < sizeof ignored / sizeof *ignored; i++) signal(ignored[i], SIG_IGN);
  signal(SIGCHLD, SIG_DFL);
  setsid();
  (void)umask(022);
  if (chdir("/") < 0) _exit(1);
  /* The kernel gives out the lowest free number, so 0, 1 and maybe 2 become /dev/null. */
  close_others(a, b);
  while ((null = open("/dev/null", O_RDWR)) >= 0 && null < 2) {}
  if (null > 2) close(null);
  find_programs();
}

/* Takes back everything except the block of an exit. */
static void finish(void) {
  int used = want.exit, keep = used || (!started && own_block());
  memset(&want, 0, sizeof want);
  want.exit = (uint32_t)keep;
  closing = 1;
  (void)apply();
  if (used) dprintf(2, "internet traffic stays blocked because mesh ended with an exit on: run mesh up again, or lift the block with: sudo mesh exit DIR off\n");
  forget();
}

static void serve(int fd, int tun) {
  static char b[TEXT + 1];
  static struct state next;
  uint32_t n;
  detach(fd, tun);
  remove_stale();
  for (;;) {
    wait_text(fd);
    if (read_all(fd, &n, sizeof n) < 0 || n > TEXT || read_all(fd, b, n) < 0) break;
    int refused = parse(b, n, &next);
    uint8_t status = 1;
    if (refused != -2) {
      want = next;
      status = apply() < 0 || refused < 0;
      started = 1;
    }
    if (write_all(fd, &status, 1) < 0) break;
  }
  finish();
  _exit(0);
}

int bm_system_start(int tun) {
  int p[2];
  if (device_name(tun, dev) < 0 || !(dev_index = if_nametoindex(dev))) return -1;
  if (!good_name(dev)) return -1;
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, p) < 0) return -1;
  /* The helper opens 0 to 2 again, so its descriptors must have other numbers. */
  if (tun <= 2 || p[0] <= 2 || p[1] <= 2 || fcntl(p[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(p[1], F_SETFD, FD_CLOEXEC) < 0) goto fail;
#ifdef SO_NOSIGPIPE
  int on = 1;
  if (setsockopt(p[0], SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on) < 0) goto fail;
#endif
  pid_t pid = fork();
  if (pid < 0) goto fail;
  if (pid == 0) serve(p[1], tun);
  close(p[1]);
  return p[0];
fail:
  close(p[0]);
  close(p[1]);
  return -1;
}

int bm_system_apply(int fd, const uint8_t *text, size_t n) {
  uint32_t length = (uint32_t)n;
  uint8_t status;
  if (fd < 0 || n > TEXT || write_all(fd, &length, sizeof length) < 0 || write_all(fd, text, n) < 0) return -1;
  return read_all(fd, &status, 1) == 0 && status == 0 ? 0 : -1;
}

/* Works in a child, so that programs get neither the caller's files nor its signals. */
int bm_system_unblock(void) {
  int p[2], end;
  uint8_t status = 1;
  if (pipe(p) < 0) return -1;
  pid_t pid = fork();
  if (pid == 0) {
    if ((end = fcntl(p[1], F_DUPFD, 3)) < 0) _exit(1);
    dev[0] = 0;
    dev_index = 0;
    detach(end, -1);
    remove_stale();
    status = remove_blocks() < 0;
    _exit(write(end, &status, 1) != 1);
  }
  close(p[1]);
  if (pid < 0 || read_all(p[0], &status, 1) < 0) status = 1;
  close(p[0]);
  while (pid > 0 && waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
  return status ? -1 : 0;
}

#if defined(__APPLE__)
/* The default route that every socket uses wins. While the network changes there can be only one that
   belongs to an interface. */
struct found { unsigned index, scoped; };
static void see_default(void *arg, const struct seen *s) {
  struct found *a = arg;
  if (s->range.bits != 0 || !s->usable) return;
  if (s->scoped && !a->scoped) a->scoped = s->index;
  if (!s->scoped && !a->index) a->index = s->index;
}
int bm_bypass(int fd, uint32_t on) {
  struct found a = {0, 0};
  if (on && routes(AF_INET, see_default, &a) < 0) return -1;
  unsigned index = a.index ? a.index : a.scoped;
  if (on && !index) return -1;
  return setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, sizeof index);
}
#else
/* The mark is set whatever `on` is, because root rights are gone when that changes. */
int bm_bypass(int fd, uint32_t on) {
  int mark = 0;
  socklen_t n = sizeof mark;
  (void)on;
  if (getsockopt(fd, SOL_SOCKET, SO_MARK, &mark, &n) == 0 && mark == MARK) return 0;
  mark = MARK;
  return setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark);
}
#endif
