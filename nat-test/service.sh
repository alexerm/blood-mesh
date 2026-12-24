#!/usr/bin/env bash
# Tests the control socket, `mesh status` and `mesh install` in one local container without a network.
# Usage: service.sh path/to/linux/mesh
# The container has no systemd, so a script that notes its arguments stands in for systemctl.
set -euo pipefail
if [ -z "${INSIDE:-}" ]; then
  dir=$(cd "$(dirname "$0")" && pwd)
  exec docker run --rm --label bmt-service --network none -e INSIDE=1 -v "$(realpath "$1")":/mesh:ro \
    -v "$dir/service.sh":/service.sh:ro -v "$(dirname "$dir")/src/native/control.c":/control.c:ro blood-mesh-build bash /service.sh
fi
failed=0
check() { if [ "$1" = 0 ]; then echo "ok    service: $2"; else echo "FAIL  service: $2"; failed=1; fi; }
yes() { local what=$1; shift; if "$@"; then check 0 "$what"; else check 1 "$what"; fi; }
install -o root -m 755 /mesh /usr/local/bin/mesh; mkdir -p /w && cd /w

cat > harness.c <<'C'
#include "/control.c"
static int failed;
static void check(int ok, const char *what) { printf("%s  service: %s\n", ok ? "ok  " : "FAIL", what); fflush(stdout); if (!ok) failed = 1; }
static uint8_t big[8 << 20], in[8 << 20];
static const uint8_t *P; static size_t N;
static int dial(void) { struct sockaddr_un a; address(&a, P, N); int c = socket(AF_UNIX, SOCK_STREAM, 0); return connect(c, (void *)&a, sizeof a) < 0 ? -1 : c; }
static int take(int fd, uint8_t *b, uint32_t *len) { int c = -1; for (int i = 0; i < 300 && c < 0; i++) { c = bm_control_accept(fd, b, 256, len, 1); if (c < 0) usleep(10000); } return c; }
static int result(pid_t p) { int s; waitpid(p, &s, 0); return WIFEXITED(s) ? WEXITSTATUS(s) : -1; }

/* serve PATH ANSWER: answers one client, for the real `mesh status`. */
static int serve(const char *path, const char *answer) {
  uint8_t b[256]; uint32_t len = 0;
  int fd = bm_control_open((const uint8_t *)path, strlen(path));
  if (fd < 0) return 1;
  puts("ready"); fflush(stdout);
  int c = take(fd, b, &len);
  if (c < 0) return 1;
  fwrite(b, 1, len, stdout); fflush(stdout);
  bm_control_answer(c, (const uint8_t *)answer, strlen(answer));
  return 0;
}

int main(int n, char **v) {
  if (n == 4) return serve(v[2], v[3]);
  uint8_t b[256]; uint32_t len = 0; struct stat s; pid_t p; int64_t t; int c, d;
  P = (const uint8_t *)v[1]; N = strlen(v[1]);
  for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 31 >> 3);
  umask(0);
  int fd = bm_control_open(P, N);
  check(fd >= 0 && stat(v[1], &s) == 0 && (s.st_mode & 0777) == 0600, "the socket has mode 0600 also with umask 0");
  check(umask(0) == 0, "the umask is restored");
  t = now_ms(); c = bm_control_accept(fd, b, 256, &len, 1);
  check(c == -1 && now_ms() - t < 50, "accept returns at once without a client");
  if ((p = fork()) == 0) { int r = bm_control_ask(P, N, (const uint8_t *)"status\n", 7, in, sizeof in); _exit(r != 1000000 || memcmp(in, big, 1000000) != 0); }
  c = take(fd, b, &len);
  check(c >= 0 && len == 7 && memcmp(b, "status\n", 7) == 0 && (fcntl(c, F_GETFD) & FD_CLOEXEC), "a request arrives with its newline");
  bm_control_answer(c, big, 1000000);
  check(result(p) == 0, "an answer of 1 MB arrives complete");
  if ((p = fork()) == 0) { d = dial(); (void)!write(d, "exit n", 6); usleep(30000); (void)!write(d, "as\n", 3); usleep(200000); _exit(0); }
  c = take(fd, b, &len);
  check(c >= 0 && len == 9 && memcmp(b, "exit nas\n", 9) == 0, "a request in two pieces is put together");
  bm_control_answer(c, big, 1); result(p);
  d = dial(); (void)!write(d, "stat", 4); t = now_ms(); c = bm_control_accept(fd, b, 256, &len, 1); t = now_ms() - t;
  check(c == -1 && t >= 90 && t < 200, "a client that does not finish its request costs 100 ms"); close(d);
  memset(in, 'x', 256); d = dial(); (void)!write(d, in, 256); t = now_ms(); c = bm_control_accept(fd, b, 256, &len, 1);
  check(c == -1 && now_ms() - t < 200, "a request that is too long is refused"); close(d);
  d = dial(); (void)!write(d, "json\n", 5); c = take(fd, b, &len); t = now_ms(); bm_control_answer(c, big, sizeof big); t = now_ms() - t;
  check(c >= 0 && t >= 90 && t < 200, "a client that does not read costs 100 ms"); close(d);
  d = dial(); (void)!write(d, "json\n", 5); c = take(fd, b, &len); close(d); bm_control_answer(c, big, sizeof big);
  check(c >= 0, "a client that is gone causes no SIGPIPE");
  if (geteuid() == 0) {
    chmod(v[1], 0777);
    if ((p = fork()) == 0) { if (setuid(1000) < 0) _exit(1); _exit(bm_control_ask(P, N, (const uint8_t *)"status\n", 7, in, sizeof in) != -3); }
    c = -1; for (int i = 0; i < 30 && c < 0; i++) { c = bm_control_accept(fd, b, 256, &len, 1); usleep(10000); }
    check(c == -1 && result(p) == 0, "another user is refused even if the file mode lets it in");
    chmod(v[1], 0600);
    if ((p = fork()) == 0) { if (setuid(1000) < 0) _exit(1); _exit(dial() != -1); }
    check(result(p) == 0, "another user cannot connect");
  }
  check(bm_control_open(P, N) == -1 && (c = dial()) >= 0, "a second program does not take over a live socket"); close(c);
  close(fd);
  check(bm_control_ask(P, N, (const uint8_t *)"status\n", 7, in, sizeof in) == -1, "a dead socket reads as not running");
  fd = bm_control_open(P, N);
  check(fd >= 0, "a dead socket is replaced");
  return failed;
}
C
cc -std=c11 -Wall -Wextra -O2 harness.c -o harness
mkdir d && ./harness d/control || failed=1

serve() { ./harness serve "$1/control" "$2" > served & server=$!; for _ in $(seq 100); do [ -s served ] && break; sleep 0.02; done; }
rm d/control; r=0; mesh status d > out 2> err || r=$?
yes "status without a running mesh: exit $r" [ "$r $(head -1 err)" = "1 mesh up is not running for d" ]
serve d $'network home\n'; r=0; mesh status d > out || r=$?; wait $server
yes "status prints the answer" [ "$r $(cat out) $(tail -1 served)" = "0 network home status" ]
rm d/control; serve d $'error: nas is not an approved exit\n'; r=0; mesh exit d nas > out 2> err || r=$?; wait $server
yes "an error answer goes to stderr and fails" [ "$r $(cat out)$(head -1 err) $(tail -1 served)" = "1 error: nas is not an approved exit exit nas" ]

useradd -u 1000 ann; mkdir -p /srv/home /other/home /srv/top; mesh keygen /srv/home > card; mesh keygen /other/home > /dev/null; mesh keygen /srv/top > /dev/null
chown -R 1000:1000 /srv/home /other/home; unit=/etc/systemd/system/mesh-home.service; mkdir -p /etc/systemd/system
fails() { local want=$1; shift; r=0; "$@" > out 2> err || r=$?; [ $r != 0 ] && head -1 err | grep "$want" > /dev/null; }
yes "install without systemd stops" fails "needs systemd" mesh install server /srv/home 443
mkdir -p /run/systemd/system
printf '#!/bin/sh\necho "$@" >> /w/calls\n[ "$1" != is-active ] || [ -e /w/active ]\n' > /usr/bin/systemctl; chmod +x /usr/bin/systemctl
yes "install without root stops" fails "needs root" setpriv --reuid 1000 --regid 1000 --clear-groups mesh install server /srv/home 443
cp /usr/local/bin/mesh /w/mesh; chmod 775 /w/mesh
yes "a program that others can change is refused" fails "users other than root can change" /w/mesh install server /srv/home 443
chmod 755 /w/mesh; chmod 777 /w
yes "a program in a folder that others can change is refused" fails "users other than root can change" /w/mesh install server /srv/home 443
chmod 755 /w
yes "nothing was written or started so far" [ ! -e $unit -a ! -e calls ]
umask 077
(cd /srv && mesh install up home 203.0.113.5:51820 mesh0 > /w/out)
yes "install writes a unit with mode 0644" [ "$(stat -c '%a %u %g' $unit)" = "644 0 0" ]
yes "the unit has absolute paths" grep -qx "ExecStart=/usr/local/bin/mesh up /srv/home 203.0.113.5:51820 mesh0" $unit
yes "the unit is loaded, enabled and started" [ "$(tr '\n' ' ' < calls)" = "is-active --quiet mesh-home.service daemon-reload enable --now mesh-home.service " ]
if command -v systemd-analyze > /dev/null; then yes "systemd accepts the unit" systemd-analyze verify $unit; else echo "      service: systemd-analyze is not here, so systemd itself did not check the unit"; fi
rm calls; touch active; mesh install server /srv/home 443 > out
yes "a second install replaces the unit and restarts" [ "$(tail -1 calls) $(grep -c '^User=1000$' $unit)" = "restart mesh-home.service 1" ]
yes "a folder with the same name elsewhere is refused" fails "is not the mesh service of /other/home" mesh install server /other/home 443
yes "its uninstall is refused too" fails "is not the mesh service of /other/home" mesh uninstall /other/home
rm calls; mesh uninstall /srv/home > out
yes "uninstall stops the service and removes the unit" [ ! -e $unit -a "$(tr '\n' ' ' < calls)" = "disable --now mesh-home.service daemon-reload " ]
yes "a second uninstall says that there is none" fails "has no mesh service" mesh uninstall /srv/home
echo "[Service]" > $unit
yes "a unit of somebody else stays" fails "is not the mesh service" mesh uninstall /srv/home; yes "and is still there" [ -e $unit ]
yes "a folder of root is refused" fails "belongs to root" mesh install up /srv/top 203.0.113.5:51820 mesh0
yes "and gets no unit" [ ! -e /etc/systemd/system/mesh-top.service ]
exit $failed
