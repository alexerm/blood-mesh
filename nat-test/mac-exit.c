#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <spawn.h>

static int fake_sysctl(int *, u_int, void *, size_t *, void *, size_t);
static int fake_spawn(pid_t *, const char *, const posix_spawn_file_actions_t *, const posix_spawnattr_t *, char *const [], char *const []);
static pid_t fake_waitpid(pid_t, int *, int);
#define sysctl fake_sysctl
#define posix_spawn fake_spawn
#define waitpid fake_waitpid
#include "../src/native/system.c"
#undef sysctl
#undef posix_spawn
#undef waitpid

static int v4[2], v6[2], deletes;

static int fake_sysctl(int *mib, u_int count, void *out, size_t *len, void *newp, size_t newlen) {
  (void)count; (void)newp; (void)newlen;
  if (!out) { *len = 4096; return 0; }
  size_t used = 0;
  for (int i = 0; i < 2; i++) {
    int family = mib[3];
    if (!(family == AF_INET ? v4[i] : v6[i])) continue;
    struct {
      struct rt_msghdr h;
      struct sockaddr_in6 dst, netmask;
    } msg;
    memset(&msg, 0, sizeof msg);
    msg.h.rtm_msglen = sizeof msg;
    msg.h.rtm_addrs = (1 << RTAX_DST) | (1 << RTAX_NETMASK);
    msg.h.rtm_flags = RTF_REJECT;
    msg.dst.sin6_len = sizeof msg.dst;
    msg.dst.sin6_family = family;
    msg.netmask.sin6_len = sizeof msg.netmask;
    if (family == AF_INET) {
      ((struct sockaddr_in *)(void *)&msg.dst)->sin_addr.s_addr = htonl(i ? 0x80000000u : 0);
      ((struct sockaddr_in *)(void *)&msg.netmask)->sin_addr.s_addr = htonl(0x80000000u);
    } else {
      msg.dst.sin6_addr.s6_addr[0] = i ? 0x80 : 0;
      msg.netmask.sin6_addr.s6_addr[0] = 0x80;
    }
    if (used + sizeof msg > *len) return -1;
    memcpy((char *)out + used, &msg, sizeof msg);
    used += sizeof msg;
  }
  *len = used;
  return 0;
}

static int fake_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                      const posix_spawnattr_t *attr, char *const argv[], char *const env[]) {
  (void)actions; (void)attr; (void)env;
  if (strcmp(path, "/sbin/route") != 0) abort();
  int add = strcmp(argv[3], "add") == 0;
  int del = strcmp(argv[3], "delete") == 0;
  int six = strcmp(argv[4], "-inet6") == 0;
  int i = strcmp(argv[5], six ? "8000::/1" : "128.0.0.0/1") == 0;
  if ((!add && !del) || (strcmp(argv[5], six ? "::/1" : "0.0.0.0/1") != 0 && !i)) abort();
  (six ? v6 : v4)[i] = add;
  deletes += del;
  *pid = 12345;
  return 0;
}

static pid_t fake_waitpid(pid_t pid, int *status, int options) {
  (void)options; *status = 0; return pid;
}

static void check(int ok, const char *what) {
  if (!ok) { fprintf(stderr, "FAIL: %s\n", what); exit(1); }
  printf("ok: %s\n", what);
}
static int blocked(void) { return v4[0] && v4[1] && v6[0] && v6[1]; }

int main(void) {
  dev_index = 42;
  strcpy(dev, "utun42");
  v4[0] = v4[1] = v6[0] = v6[1] = 1;
  check(apply() == 0 && blocked() && deletes == 0, "first state of another mesh preserves all crash blocks");
  started = 1;
  check(apply() == 0 && blocked(), "later state without exit preserves blocks");
  want.exit = 1;
  check(apply() == 0 && blocked(), "starting an exit keeps blocks");
  want.exit = 0;
  check(apply() == 0 && !blocked(), "switching this exit off removes blocks");
  want.exit = 1;
  check(apply() == 0 && blocked(), "exit establishes both IPv4 and IPv6 blocks");
  finish();
  check(blocked(), "an exit ending keeps blocks");
  dev_index = 0;
  check(remove_blocks() == 0 && !blocked(), "explicit unblock removes blocks");
  return 0;
}
