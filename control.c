#define _GNU_SOURCE
#define _DARWIN_C_SOURCE
/* The Unix socket behind `mesh status`, see control.blood, and system calls for service.blood. */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <sys/syslimits.h>
#else
#include <linux/limits.h>
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0 /* macOS uses SO_NOSIGPIPE */
#endif

static int64_t now_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Waits until `fd` is ready for `what`. Returns 0 once `end` has passed. */
static int ready(int fd, short what, int64_t end) {
  for (;;) {
    int64_t left = end - now_ms();
    struct pollfd p = {.fd = fd, .events = what};
    int r = left > 0 ? poll(&p, 1, (int)left) : 0;
    if (r >= 0 || errno != EINTR) return r > 0;
  }
}

/* Makes calls on `fd` return at once, closes it in programs we start and turns SIGPIPE into an error. */
static int prepare(int fd) {
#ifdef SO_NOSIGPIPE
  int on = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on) < 0) return -1;
#endif
  return fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ? -1 : 0;
}

/* Paths longer than sun_path are refused: 103 bytes on macOS, 107 on Linux. */
static int address(struct sockaddr_un *a, const uint8_t *path, size_t n) {
  memset(a, 0, sizeof *a);
  a->sun_family = AF_UNIX;
  if (n == 0 || n >= sizeof a->sun_path || memchr(path, 0, n)) return -1;
  memcpy(a->sun_path, path, n);
  return 0;
}

static int send_all(int fd, const uint8_t *b, size_t n, int64_t end) {
  while (n > 0) {
    ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
    if (w > 0) { b += w; n -= (size_t)w; continue; }
    if (w < 0 && errno == EINTR) continue;
    if (w == 0 || (errno != EAGAIN && errno != EWOULDBLOCK) || !ready(fd, POLLOUT, end)) return -1;
  }
  return 0;
}

/* Whether `a` is a socket on which nothing listens any more. */
static int is_leftover(const struct sockaddr_un *a) {
  struct stat s;
  if (lstat(a->sun_path, &s) < 0 || !S_ISSOCK(s.st_mode)) return 0;
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return 0;
  int refused = prepare(fd) == 0 && connect(fd, (const struct sockaddr *)a, sizeof *a) < 0 && errno == ECONNREFUSED;
  close(fd);
  return refused;
}

/* Listens on `path`, which only the owner may use, and replaces a socket left by a crash. */
int bm_control_open(const uint8_t *path, size_t n) {
  struct sockaddr_un a;
  if (address(&a, path, n) < 0) return -1;
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  if (prepare(fd) == 0) {
    mode_t old = umask(0077);
    int r = bind(fd, (struct sockaddr *)&a, sizeof a);
    if (r < 0 && errno == EADDRINUSE && is_leftover(&a) && unlink(a.sun_path) == 0) r = bind(fd, (struct sockaddr *)&a, sizeof a);
    umask(old);
    if (r == 0) {
      if (chmod(a.sun_path, 0600) == 0 && listen(fd, 16) == 0) return fd;
      unlink(a.sun_path);
    }
  }
  close(fd);
  return -1;
}

/* Only our own user and root may ask. */
static int may_ask(int fd) {
  uid_t uid;
#ifdef __APPLE__
  gid_t gid;
  if (getpeereid(fd, &uid, &gid) < 0) return 0;
#else
  struct ucred c;
  socklen_t l = sizeof c;
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &l) < 0) return 0;
  uid = c.uid;
#endif
  return uid == 0 || uid == geteuid();
}

/* Takes one waiting client, if any, and reads its request into `b`. Returns the client's descriptor
   and stores the length in `len[0]`, or returns -1. Waits at most 100 ms for a slow client. A request
   ends with a newline, which counts in the length. */
int bm_control_accept(int fd, uint8_t *b, size_t bn, uint32_t *len, size_t ln) {
#ifdef __linux__
  /* Android apps use accept4 so the new descriptor is private from creation. */
  int c = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
#else
  int c = accept(fd, NULL, NULL);
#endif
  if (c < 0) return -1;
  int64_t end = now_ms() + 100;
  size_t n = 0;
  if (ln > 0 && prepare(c) == 0 && may_ask(c)) while (n < bn) {
    ssize_t r = recv(c, b + n, bn - n, 0);
    if (r > 0) {
      uint8_t *line = memchr(b + n, '\n', (size_t)r);
      n += (size_t)r;
      if (line) { len[0] = (uint32_t)(line - b + 1); return c; }
    } else if (r == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) break;
    if (!ready(c, POLLIN, end)) break;
  }
  close(c);
  return -1;
}

/* Sends the answer and closes the client. A client that does not read costs at most 100 ms. */
void bm_control_answer(int client, const uint8_t *b, size_t bn) {
  if (client < 0) return;
  (void)send_all(client, b, bn, now_ms() + 100);
  close(client);
}

/* Client side: sends `request` to `path` and reads the answer into `out`. Returns its length, or
   -1 when nothing listens, -2 when `path` cannot be used, -3 without a complete answer in 5 s. */
int bm_control_ask(const uint8_t *path, size_t n, const uint8_t *request, size_t rn, uint8_t *out, size_t on) {
  struct sockaddr_un a;
  if (address(&a, path, n) < 0) return -2;
  int64_t end = now_ms() + 5000;
  int fd = socket(AF_UNIX, SOCK_STREAM, 0), r;
  if (fd < 0) return -2;
  struct timeval t = {.tv_sec = 5};
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t); /* on Linux connect waits while the queue is full */
  if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) {
    r = errno == ENOENT || errno == ENOTDIR || errno == ECONNREFUSED ? -1 : errno == EAGAIN || errno == EINTR ? -3 : -2;
  } else if (prepare(fd) < 0 || send_all(fd, request, rn, end) < 0) {
    r = -3;
  } else {
    size_t got = 0;
    for (r = -3; got < on && ready(fd, POLLIN, end);) {
      ssize_t k = recv(fd, out + got, on - got, 0);
      if (k > 0) got += (size_t)k;
      else if (k == 0) { r = got > 0 && got <= INT32_MAX ? (int)got : -3; break; }
      else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) break;
    }
  }
  close(fd);
  return r;
}

static int copy_text(const char *s, uint8_t *out, size_t on) {
  size_t n = strlen(s);
  if (n > on) return -1;
  memcpy(out, s, n);
  return (int)n;
}

/* The absolute path of the running program, without symbolic links. Returns its length or -1. */
int bm_service_program(uint8_t *out, size_t on) {
  char full[PATH_MAX];
#ifdef __APPLE__
  char raw[PATH_MAX];
  uint32_t n = sizeof raw;
  if (_NSGetExecutablePath(raw, &n) != 0 || !realpath(raw, full)) return -1;
#else
  if (!realpath("/proc/self/exe", full)) return -1;
#endif
  return copy_text(full, out, on);
}

/* Stores the user and group that own `path`, and the user we run as. */
int bm_service_owner(const uint8_t *path, size_t n, uint32_t *out, size_t on) {
  char p[PATH_MAX];
  struct stat s;
  if (n >= sizeof p || on < 3) return -1;
  memcpy(p, path, n);
  p[n] = 0;
  if (stat(p, &s) < 0) return -1;
  out[0] = s.st_uid;
  out[1] = s.st_gid;
  out[2] = geteuid();
  return 0;
}

/* The name of the user `uid`. Returns its length or -1. */
int bm_service_user(uint32_t uid, uint8_t *out, size_t on) {
  struct passwd *p = getpwuid((uid_t)uid);
  return p ? copy_text(p->pw_name, out, on) : -1;
}

/* Runs a program without a shell and with a fixed environment. Returns its exit code or -1. */
static int run(const char *const *args, int quiet) {
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL};
    int null = open("/dev/null", O_RDWR);
    if (null < 0 || dup2(null, 0) < 0 || (quiet && (dup2(null, 1) < 0 || dup2(null, 2) < 0))) _exit(127);
    execve(args[0], (char *const *)args, env);
    _exit(127);
  }
  int status;
  while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Starts (`on` 1) or stops (0) the service `name` whose file is in place, or reads the service files
   again (2, Linux only). Starting replaces a running copy. Returns 0 on success. */
int bm_service_run(uint32_t on, const uint8_t *name, size_t n) {
  char id[128], path[160];
  if (n == 0 || n > 63) return -1;
  for (size_t i = 0; i < n; i++) {
    uint8_t c = name[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return -1;
  }
#ifdef __APPLE__
  const char *ctl = "/bin/launchctl";
  if (on == 2) return 0;
  snprintf(id, sizeof id, "system/to.renamed.mesh.%.*s", (int)n, (const char *)name);
  snprintf(path, sizeof path, "/Library/LaunchDaemons/to.renamed.mesh.%.*s.plist", (int)n, (const char *)name);
  const char *print[] = {ctl, "print", id, NULL}, *out[] = {ctl, "bootout", id, NULL};
  const char *in[] = {ctl, "bootstrap", "system", path, NULL};
  if (run(print, 1) == 0) {
    /* bootout can return before the service has ended. */
    (void)run(out, 0);
    int64_t end = now_ms() + 25000;
    while (run(print, 1) == 0) {
      if (now_ms() > end) return -1;
      usleep(200000);
    }
  }
  return on ? run(in, 0) : 0;
#else
  const char *ctl = access("/usr/bin/systemctl", X_OK) == 0 ? "/usr/bin/systemctl" : "/bin/systemctl";
  (void)path;
  snprintf(id, sizeof id, "mesh-%.*s.service", (int)n, (const char *)name);
  const char *reload[] = {ctl, "daemon-reload", NULL}, *stop[] = {ctl, "disable", "--now", id, NULL};
  const char *enable[] = {ctl, "enable", "--now", id, NULL}, *restart[] = {ctl, "restart", id, NULL};
  if (on == 2) return run(reload, 0);
  if (!on) return run(stop, 0);
  int running = run((const char *[]){ctl, "is-active", "--quiet", id, NULL}, 1) == 0;
  int r = run(reload, 0);
  if (r == 0) r = run(enable, 0);
  return r == 0 && running ? run(restart, 0) : r;
#endif
}

/* Creates the log file `path`, writable for the user the service runs as. */
int bm_service_log(const uint8_t *path, size_t n, uint32_t uid, uint32_t gid) {
  char p[PATH_MAX];
  if (n >= sizeof p) return -1;
  memcpy(p, path, n);
  p[n] = 0;
  int fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0644);
  if (fd < 0) return -1;
  int r = fchown(fd, uid, gid) < 0 || fchmod(fd, 0644) < 0 ? -1 : 0;
  close(fd);
  return r;
}


