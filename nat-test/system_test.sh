#!/usr/bin/env bash
# Tests system.c on Linux in containers without a network, one per part. Usage: system_test.sh [PART...]. Takes about 30 seconds.
set -uo pipefail
if [ -z "${INSIDE:-}" ]; then
  src=${SRC:-$(cd "$(dirname "$0")/.." && pwd)}; here=$(cd "$(dirname "$0")/.." && pwd)
  [ $# = 0 ] && set -- basic exit repair chains forward several cleanup
  logs=$(mktemp -d)
  for part in "$@"; do
    # systempaths=unconfined makes /proc/sys writable; the settings belong to the container's network.
    { COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$src/src/native" system.c system.h -C "$here" nat-test/system_test.sh | docker run --rm -i --name "bmr-system-$part-$$" --label bmt-system --network none \
      --cap-add NET_ADMIN --security-opt systempaths=unconfined --device /dev/net/tun -e INSIDE="$part" -e SANITIZE="${SANITIZE:-}" blood-mesh-build \
      bash -c 'mkdir /t; cd /t; tar xf -; exec bash nat-test/system_test.sh < /dev/null' > "$logs/$part" 2>&1; echo $? > "$logs/$part.code"; } &
  done
  wait; result=0
  for part in "$@"; do cat "$logs/$part"; [ "$(cat "$logs/$part.code")" = 0 ] || result=1; done
  rm -r "$logs"
  exit $result
fi

failed=0; passed=0
ok() { if [ "$1" = 0 ]; then passed=$((passed + 1)); else echo "FAIL  $2"; failed=1; fi; }
is() { [ "$1" = "$2" ]; local r=$?; ok $r "$3"; [ $r = 0 ] || diff <(echo "$2") <(echo "$1") | sed 's/^/      /'; }
has() { [[ "$1" == *"$2"* ]]; ok $? "$3 (no \"$2\")"; }
hasnt() { [[ "$1" != *"$2"* ]]; ok $? "$3 (found \"$2\")"; }

# The driver opens a device, then reads commands: `apply FILE` prints the result, `send FROM TO` puts a
# packet into the system as if it came from the device, `got` prints the packets that the system sent
# into it, `udp TO` and `marked TO` send from a socket, `ranges` and `bypass` print results. With `lan`
# the device is an ordinary network without a helper. `driver unblock` only calls bm_system_unblock.
cat > driver.c <<'C'
#define _GNU_SOURCE
#include "system.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <net/if.h>
#include <linux/if_addr.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <errno.h>
#include <unistd.h>
int bm_system_unblock(void) __attribute__((weak));
/* Every change that system.c sends to the kernel comes through here. It is written to /log in the words
   of the `ip` program, and is spoiled when it matches the pattern in /deny, so that the kernel refuses it. */
ssize_t __real_send(int fd, const void *b, size_t n, int flags);
ssize_t __wrap_send(int fd, const void *b, size_t n, int flags) {
  const struct nlmsghdr *h = b;
  char s[400], ip[64], name[IFNAMSIZ], deny[200] = "";
  int domain = 0, at = 0, six, add;
  socklen_t l = sizeof domain;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &l) < 0 || domain != AF_NETLINK || !(h->nlmsg_flags & NLM_F_ACK)) return __real_send(fd, b, n, flags);
  const uint8_t *m = NLMSG_DATA(h);
  size_t head = h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR ? sizeof(struct ifaddrmsg) : sizeof(struct rtmsg);
  const struct rtattr *a[32] = {0};
  int left = (int)(h->nlmsg_len - NLMSG_LENGTH(head));
  for (const struct rtattr *x = (const void *)(m + NLMSG_ALIGN(head)); RTA_OK(x, left); x = RTA_NEXT(x, left)) if (x->rta_type < 32) a[x->rta_type] = x;
#define NUMBER(t) (*(const uint32_t *)RTA_DATA(a[t]))
#define SAY(...) at += snprintf(s + at, sizeof s - (size_t)at, __VA_ARGS__)
  six = m[0] == AF_INET6;
  add = h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_NEWRULE;
  SAY("ip %s", six ? "-6 " : "");
  if (h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) SAY("addr %s %s/%d dev %s", add ? "replace" : "del", inet_ntop(m[0], RTA_DATA(a[IFA_LOCAL]), ip, sizeof ip), m[1], if_indextoname(((const struct ifaddrmsg *)(const void *)m)->ifa_index, name) ? name : "?");
  else if (h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_DELROUTE) {
    const struct rtmsg *r = (const void *)m;
    SAY("route %s ", !add ? "del" : h->nlmsg_flags & NLM_F_REPLACE ? "replace" : "add");
    if (r->rtm_type == RTN_UNREACHABLE) SAY("unreachable ");
    if (a[RTA_DST]) SAY("%s/%d", inet_ntop(m[0], RTA_DATA(a[RTA_DST]), ip, sizeof ip), r->rtm_dst_len); else SAY("default");
    if (a[RTA_OIF]) SAY(" dev %s", if_indextoname(NUMBER(RTA_OIF), name) ? name : "?");
    SAY(" table %u", NUMBER(RTA_TABLE));
    if (r->rtm_protocol) SAY(" proto %d", r->rtm_protocol);
    if (a[RTA_PREFSRC]) SAY(" src %s", inet_ntop(m[0], RTA_DATA(a[RTA_PREFSRC]), ip, sizeof ip));
  } else {
    SAY("rule %s pref %u", add ? "add" : "del", NUMBER(FRA_PRIORITY));
    if (a[FRA_DST]) SAY(" to %s/%d", inet_ntop(m[0], RTA_DATA(a[FRA_DST]), ip, sizeof ip), m[1]);
    if (a[FRA_FWMARK]) SAY(" not fwmark %u", NUMBER(FRA_FWMARK));
  }
  int f = open("/log", O_WRONLY | O_APPEND | O_CLOEXEC);
  dprintf(f, "%s\n", s);
  close(f);
  if ((f = open("/deny", O_RDONLY | O_CLOEXEC)) >= 0) { ssize_t k = read(f, deny, sizeof deny - 1); deny[k > 0 ? k : 0] = 0; close(f); }
  deny[strcspn(deny, "\n")] = 0;
  static uint32_t copy[256];
  memcpy(copy, b, n);
  regex_t e;
  if (*deny && regcomp(&e, deny, REG_EXTENDED | REG_NOSUB) == 0) {
    if (regexec(&e, s, 0, NULL, 0) == 0) ((struct nlmsghdr *)copy)->nlmsg_type = 0xfff0;
    regfree(&e);
  }
  return __real_send(fd, copy, n, flags);
}
static void packet(int tun, const char *from, const char *to) {
  if (strchr(to, ':')) {
    uint8_t q[48] = {0x60, 0, 0, 0, 0, 8, 17, 64};
    inet_pton(AF_INET6, from, q + 8); inet_pton(AF_INET6, to, q + 24);
    q[40] = 0x30; q[41] = 0x39; q[43] = 53; q[45] = 8;
    uint32_t t = 17 + 8;
    for (int i = 8; i < 48; i += 2) t += (uint32_t)q[i] << 8 | q[i + 1];
    t = (t & 0xffff) + (t >> 16); t += t >> 16; t = ~t;
    q[46] = (uint8_t)(t >> 8); q[47] = (uint8_t)t;
    printf("%d\n", write(tun, q, sizeof q) == sizeof q ? 0 : -1);
    return;
  }
  uint8_t p[28] = {0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30, 0x39, 0, 53, 0, 8, 0, 0};
  uint32_t a = inet_addr(from), b = inet_addr(to), sum = 0;
  memcpy(p + 12, &a, 4); memcpy(p + 16, &b, 4);
  for (int i = 0; i < 20; i += 2) sum += (uint32_t)p[i] << 8 | p[i + 1];
  sum = (sum & 0xffff) + (sum >> 16); sum += sum >> 16; sum = ~sum;
  p[10] = (uint8_t)(sum >> 8); p[11] = (uint8_t)sum;
  printf("%d\n", write(tun, p, sizeof p) == sizeof p ? 0 : -1);
}
/* Every packet once, as FROM>TO, without the kernel's own multicast. */
static void got(int tun) {
  static char all[65536];
  uint8_t p[2000]; char a[64], b[64], one[140]; ssize_t n;
  all[0] = 0;
  while ((n = read(tun, p, sizeof p)) > 0) {
    int six = p[0] >> 4 == 6;
    if (n < 20 || (six && (n < 40 || p[24] == 0xff || p[24] == 0xfe)) || (!six && p[16] >= 224)) continue;
    inet_ntop(six ? AF_INET6 : AF_INET, p + (six ? 8 : 12), a, sizeof a); inet_ntop(six ? AF_INET6 : AF_INET, p + (six ? 24 : 16), b, sizeof b);
    snprintf(one, sizeof one, "%s%s>%s", *all ? " " : "", a, b);
    if (!strstr(all, *all ? one + 1 : one) && strlen(all) + strlen(one) < sizeof all) strcat(all, one);
  }
  puts(*all ? all : "-");
}
static void udp(const char *to, int marked) {
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(53)}; struct sockaddr_in6 b = {.sin6_family = AF_INET6, .sin6_port = htons(53)};
  int six = strchr(to, ':') != NULL, s = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
  inet_pton(AF_INET, to, &a.sin_addr); inet_pton(AF_INET6, to, &b.sin6_addr);
  if (marked) bm_bypass(s, 1);
  ssize_t n = six ? sendto(s, "x", 1, 0, (void *)&b, sizeof b) : sendto(s, "x", 1, 0, (void *)&a, sizeof a);
  puts(n == 1 ? "sent" : "refused");
  close(s);
}
int main(int c, char **v) {
  static uint8_t b[200000];
  static char line[256], file[128], to[128];
  struct ifreq r = {0};
  if (c < 2) return 2;
  if (strcmp(v[1], "unblock") == 0) { printf("%d\n", bm_system_unblock ? bm_system_unblock() : -2); return 0; }
  strncpy(r.ifr_name, v[1], sizeof r.ifr_name - 1);
  r.ifr_flags = IFF_TUN | IFF_NO_PI;
  int tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
  if (ioctl(tun, TUNSETIFF, &r) < 0) { puts("no device"); return 1; }
  int leak = open("/etc/passwd", O_RDONLY); (void)leak;
  int fd = c > 2 ? 0 : bm_system_start(tun);
  setvbuf(stdout, NULL, _IOLBF, 0);
  printf("start %d\n", fd < 0 ? -1 : 0);
  while (fgets(line, sizeof line, stdin)) {
    if (sscanf(line, "apply %127s", file) == 1) {
      int f = open(file, O_RDONLY); size_t n = 0; ssize_t k;
      while ((k = read(f, b + n, sizeof b - n)) > 0) n += (size_t)k;
      close(f);
      printf("%d\n", bm_system_apply(fd, b, n));
    } else if (sscanf(line, "send %127s %127s", file, to) == 2) packet(tun, file, to);
    else if (strcmp(line, "got\n") == 0) got(tun);
    else if (sscanf(line, "udp %127s", file) == 1) udp(file, 0);
    else if (sscanf(line, "marked %127s", file) == 1) udp(file, 1);
    else if (strcmp(line, "raw\n") == 0) { uint32_t n = 70000; printf("%zd\n", write(fd, &n, 4)); }
    else if (strcmp(line, "ranges\n") == 0) {
      uint32_t o[2048]; int n = bm_system_ranges(tun, o, 2048);
      for (int i = 0; i < n; i++) printf("%u.%u.%u.%u/%u ", o[2*i] >> 24, o[2*i] >> 16 & 255, o[2*i] >> 8 & 255, o[2*i] & 255, o[2*i+1]);
      puts("");
    } else if (strcmp(line, "bypass\n") == 0) {
      int s = socket(AF_INET, SOCK_DGRAM, 0), m = 0; socklen_t l = sizeof m; int x = bm_bypass(s, 0);
      getsockopt(s, SOL_SOCKET, SO_MARK, &m, &l); printf("%d %x %d\n", x, m, bm_bypass(s, 1));
    }
  }
  return 0;
}
C
if [ -n "$SANITIZE" ]; then flags='-fsanitize=address,undefined -fno-omit-frame-pointer'; export ASAN_OPTIONS=detect_leaks=0; else flags='-fsanitize=undefined -fsanitize-trap=undefined'; fi
clang -std=c11 -Wall -Wextra -Werror -O1 -g $flags -I. -Wl,--wrap=send driver.c system.c -o driver || exit 1

# Programs that write down their calls. `/deny` holds a pattern of calls that fail. mesh must do without `ip`.
real_ip=$(readlink -f "$(command -v ip)"); multi=$(readlink -f /usr/sbin/iptables)
wrap() { # wrap PATH COMMAND...
  local at=$1 name; name=$(basename "$1"); shift; rm -f "$at"
  printf '#!/bin/bash\n[ -s /proc/$$/environ ] && echo "%s has an environment" >> /log\necho "%s $*" >> /log\n[ -s /deny ] && [[ "%s $*" =~ $(cat /deny) ]] && exit 2\nexec %s "$@"\n' "$name" "$name" "$name" "$*" > "$at"; chmod +x "$at"
}
cp "$real_ip" /t/ip; : > /log; : > /deny
rm -f /bin/ip /sbin/ip /usr/bin/ip /usr/sbin/ip
for name in iptables iptables-restore ip6tables ip6tables-restore; do wrap "/usr/sbin/$name" "$multi" "$name"; done
IP=/t/ip; ipt() { "$multi" iptables "$@"; }; ipt6() { "$multi" ip6tables "$@"; }
calls() { cat /log; : > /log; }


# up NAME, lan NAME, tell NAME COMMAND, state NAME LINES, end NAME
declare -A in out pid
begin() { # begin NAME ARGUMENTS...
  rm -f "/$1.in" "/$1.out"; mkfifo "/$1.in" "/$1.out"
  ./driver "$@" < "/$1.in" > "/$1.out" 2>> /errors & pid[$1]=$!; disown $!
  exec {i}> "/$1.in" {o}< "/$1.out"; in[$1]=$i; out[$1]=$o
  read -r -t 5 -u "$o" got; is "$got" "start 0" "helper of $1 starts"
}
up() { begin "$1"; }
lan() { begin "$1" lan; $IP addr add "$2" dev "$1"; $IP link set "$1" up; }
tell() { echo "$2" >&"${in[$1]}"; got=; read -r -t 25 -u "${out[$1]}" got; }
state() { printf "$2" > /wanted; tell "$1" "apply /wanted"; }
helpers() { ps -C driver -o stat= | grep -vc Z; }
gone() { # gone COUNT: waits until this many processes are left
  for _ in $(seq 100); do [ "$(helpers)" -le "$1" ] && return; sleep 0.05; done; ok 1 "helper ends"
}
kill9() { local i=${in[$1]} o=${out[$1]}; local n; n=$(helpers); kill -9 "${pid[$1]}"; exec {i}>&- {o}<&-; unset "in[$1]" "out[$1]"; gone $((n - 2)); }
finish() { local i=${in[$1]} o=${out[$1]}; local n; n=$(helpers); exec {i}>&- {o}<&-; unset "in[$1]" "out[$1]"; gone $((n - 2)); }
soon() { # soon SECONDS TEXT COMMAND...: waits until the command succeeds
  local n=$(($1 * 20)) what=$2; shift 2
  while [ $n -gt 0 ]; do "$@" > /dev/null 2>&1 && { ok 0 ""; return; }; sleep 0.05; n=$((n - 1)); done; ok 1 "$what"
}
via() { [[ "$($IP route get $1 2>&1)" == *"dev $2 "* ]]; } # via "TO..." DEVICE
refused() { ! $IP route get $1 > /dev/null 2>&1; }
# Stops them first, so that the helper cannot clean up between the two signals.
kill_both() { pkill -STOP "$@"; pkill -9 "$@"; }
unblock() { ./driver unblock 2>> /errors; }
forwards() { cat "/proc/sys/net/ipv4/conf/$1/forwarding"; }
mark_setting() { cat /proc/sys/net/ipv4/conf/all/src_valid_mark; }
no_block() { is "$($IP rule; $IP -6 rule)" "$plain_rules" "$1"; }
system() {
  $IP rule; $IP -6 rule; { $IP route show table all; $IP -6 route show table all; } | sed 's/ linkdown//'; $IP -o addr | sed 's/^[0-9]*: //'; $IP -o link | sed 's/^[0-9]*: //'
  for t in filter nat mangle; do echo "$t"; ipt -t $t -S; done; ipt6 -S
  grep . /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/conf/*/forwarding /proc/sys/net/ipv6/conf/*/forwarding /proc/sys/net/ipv6/conf/*/accept_ra /proc/sys/net/ipv4/conf/all/src_valid_mark
  ls /run/blood-mesh 2>/dev/null | grep -v lock
}

# This system: a LAN with the default route, a second LAN, and Docker's policy.
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv4.ip_forward=0 net.ipv4.conf.all.src_valid_mark=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
$IP link set lo up
for d in lan0:192.168.50.1/24 lan1:172.20.0.1/16; do
  $IP link add "${d%%:*}" type dummy; $IP addr add "${d#*:}" dev "${d%%:*}"; $IP link set "${d%%:*}" up arp off
done
$IP addr add 2a01:db8::1/64 dev lan0 nodad; $IP route add default via 192.168.50.254; $IP -6 route add default via 2a01:db8::ff dev lan0
$IP route add 100.70.1.2 dev lan1 table 52; $IP route add 10.9.0.0/16 via 192.168.50.7
for t in filter nat mangle; do ipt -t $t -N x; ipt -t $t -X x; done; ipt6 -N x; ipt6 -X x
ipt -P FORWARD DROP; ipt -A FORWARD -i lan1 -j DROP; ipt -t nat -A POSTROUTING -o lan1 -j ACCEPT
sleep 0.2; plain_rules=$($IP rule; $IP -6 rule); before=$(system)
base='address 10.77.0.2\nroute 10.77.0.0/16\n'
H=fd11:1111:1111 W=fd22:2222:2222   # the IPv6 /48 of mesh0 and of mesh1
table() { $IP route show table $((0x626d0000 + $(cat "/sys/class/net/$1/ifindex"))); }

basic() {
echo "--- address, routes and names"
up mesh0
calls > /dev/null; state mesh0 "$base"; is "$got" 0 "apply"
has "$($IP -o -4 addr show mesh0)" "10.77.0.2/32" "address"; has "$($IP link show mesh0)" "mtu 1280" "MTU"; has "$($IP link show mesh0)" ",UP" "device is up"
has "$(table mesh0)" "10.77.0.0/16 dev mesh0 proto 98 scope link src 10.77.0.2" "route"
via 10.77.0.3 mesh0; ok $? "the mesh range goes into the device"
$IP route add 10.77.0.0/17 via 192.168.50.66; via 10.77.0.3 mesh0; ok $? "a more specific route in the main table does not take mesh traffic"
tell mesh0 got; tell mesh0 "udp 10.77.0.3"; tell mesh0 got; is "$got" "10.77.0.2>10.77.0.3" "a packet to the mesh arrives in the device"; $IP route del 10.77.0.0/17
hasnt "$(calls)" "environment" "programs run without environment"
state mesh0 "$base"; is "$got" 0 "apply again"; is "$(calls)" "" "no commands for the same state"
state mesh0 "${base}route 10.88.0.0/16\n"; is "$(calls)" "ip route replace 10.88.0.0/16 dev mesh0 table $((0x626d0000 + $(cat /sys/class/net/mesh0/ifindex))) proto 98 src 10.77.0.2" "one command for one more route"
state mesh0 "$base"; is "$(calls)" "ip route del 10.88.0.0/16 dev mesh0 table $((0x626d0000 + $(cat /sys/class/net/mesh0/ifindex))) proto 98" "one command for one route less"
state mesh0 "${base}route 192.168.50.0/24\n"; is "$got" 0 "a range that another interface has too"; via 192.168.50.9 mesh0; ok $? "the mesh gets its range"
has "$($IP route)" "192.168.50.0/24 dev lan0" "the other route stays"
state mesh0 'address 10.78.0.2\nroute 10.77.0.0/16\n'; is "$got" 0 "new address"
hasnt "$($IP -4 addr show mesh0)" "10.77.0.2" "old address"; has "$(table mesh0)" "10.77.0.0/16 dev mesh0 proto 98 scope link src 10.78.0.2" "route with the new address"
state mesh0 "${base}dns 10.77.255.53 home.mesh\n"; is "$got" 0 "names without systemd-resolved"
state mesh0 "${base}dns 10.77.255.53 home.mesh other.mesh\n"; is "$got" 0 "names without systemd-resolved, changed"
is "$(grep -c 'configure 10.77.255.53 by hand' /errors)" 1 "one message about names"
helper=$(pgrep -x driver -P "${pid[mesh0]}")
is "$(ls -l /proc/"$helper"/fd | awk 'NR>1{print $NF}' | sed 's/\[.*//;s/.*errors/errors/;s/[0-9]*-[0-9]*$/FILE/' | sort | xargs)" "/dev/net/tun /dev/null /dev/null /run/blood-mesh /run/blood-mesh/FILE errors socket: socket:" "open files of the helper"
kill -TERM "$helper"; kill -INT "$helper"; kill -HUP "$helper"; state mesh0 "$base"; is "$got" 0 "helper ignores signals"

echo "--- IPv6 address"
six=fd12:3456:789a:1:2:3:4:5
calls > /dev/null; state mesh0 "${base}address6 $six\n"; is "$got" 0 "IPv6 address"; has "$($IP -6 -o addr show mesh0)" "$six/48" "it is on the device"
via fd12:3456:789a::9 mesh0; ok $? "the /48 goes into the device"; is "$(calls)" "ip -6 addr replace $six/48 dev mesh0" "one command for it"
state mesh0 "${base}address6 $six\n"; is "$(calls)" "" "no commands for the same IPv6 address"
tell mesh0 got; tell mesh0 "udp fd12:3456:789a::9"; tell mesh0 got; is "$got" "$six>fd12:3456:789a::9" "an IPv6 packet to the mesh arrives in the device"
state mesh0 "${base}address6 fd12:3456:789a::7\n"; is "$got" 0 "new IPv6 address"; hasnt "$($IP -6 addr show mesh0)" "$six" "old IPv6 address"
$IP addr del fd12:3456:789a::7/48 dev mesh0; soon 5 "a removed IPv6 address comes back" bash -c "$IP -6 addr show mesh0 | grep fd12:3456:789a::7"
calls > /dev/null; state mesh0 "${base}address6 fd12:3456:789a::7\nroute6 $W::/48\n"; is "$got" 0 "the range of another mesh"; is "$(calls | wc -l)" 1 "one command for it"
via $W::9 mesh0; ok $? "it goes into the device"; tell mesh0 got; tell mesh0 "udp $W::9"; tell mesh0 got; is "$got" "fd12:3456:789a::7>$W::9" "with this device's address"
state mesh0 "${base}address6 fd12:3456:789a::7\nroute6 $W::/48\n"; is "$(calls)" "" "no commands for the same IPv6 route"
$IP -6 route del $W::/48 dev mesh0; soon 5 "a removed IPv6 route comes back" via $W::9 mesh0
state mesh0 "${base}address6 fd12:3456:789a::7\n"; is "$got" 0 "route away"; hasnt "$($IP -6 route)" "$W" "the IPv6 route is gone"
state mesh0 "$base"; is "$got" 0 "without IPv6"; hasnt "$($IP -6 addr show mesh0)" "fd12:" "the IPv6 address is gone"

echo "--- refused lines"
lines=0
while IFS= read -r l; do
  calls > /dev/null; state mesh0 "${base}${l}\nroute 10.99.0.0/16\n"; is "$got" -1 "refuses: $l"; lines=$((lines + 1))
  is "$(calls | grep -v 'route .* 10.99.0.0/16')" "" "no command for: $l"
  has "$(table mesh0)" "10.99.0.0/16" "the line after it works: $l"
  state mesh0 "$base"
done <<'L'
route 0.0.0.0/0
route 8.8.8.0/24
route 10.0.0.0/7
route 11.0.0.0/8
route 172.0.0.0/8
route 172.32.0.0/16
route 100.128.0.0/16
route 169.254.0.0/16
route 127.0.0.0/8
route 10.77.0.1/16
route 10.77.0.0/33
route 10.77.0.0
route 10.77.0/24
route 010.77.0.0/16
route 10.256.0.0/16
route 10.77.0.0/16;id
route 10.77.0.0/16 dev lan0
route  10.98.0.0/16
route 10.98.0.0/16 
route -10.98.0.0/16
route 4294967306.0.0.0/8
address 10.77.0.9
address 8.8.8.8
address6 2001:db8::1
address6 fe80::1
address6 fd00::1/48
address6 fd00::1 
address6 10.77.0.2
address6
route6 2001:db8::/48
route6 fd00::/8
route6 fd00:1:2:3::/48
route6 fd00:1:2::/64
route6 fd00:1:2::
route6 10.77.0.0/16
route6 fd00:1:2::/48 dev lan0
exit now
exit\0
 exit
EXIT
dns 10.77.255.53
dns 10.77.255.53 
dns 8.8.8.8 home.mesh
dns 10.77.255.53 example.com
dns 10.77.255.53 mesh
dns 10.77.255.53 .mesh
dns 10.77.255.53 a..mesh
dns 10.77.255.53 ../home.mesh
dns 10.77.255.53 a/b.mesh
dns 10.77.255.53 home.mesh  b.mesh
dns 10.77.255.53 home.mesh b.com
dns 10.77.255.53 $(id).mesh
dns 10.77.255.53 a_b.mesh
dns 10.77.255.53 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.mesh
forward 10.77.0.0/16
forward 10.77.0.0/16 192.168.50.0/24 nat
forward 10.77.0.0/16 8.8.8.0/24
forward 10.77.0.0/16 0.0.0.0/0
forward 10.77.0.0/16 fd00:1:2::/48
forward6 fd00:1:2::/48
forward6 fd00:1:2::/48 2001:db8::/48
forward6 fd00:1:2::/48 fd00:1:3::/48 nat
forward6 fd00:1:2::/48 192.168.50.0/24
forward6 fd00:1:2::/48 exit
forward 0.0.0.0/0 exit
forward 8.8.8.8/32 exit
forward 10.77.0.0/16 exit -j ACCEPT
forward 10.77.0.0/16 192.168.50.0/24 -j ACCEPT
flush
\0
L
state mesh0 "${base}\n"; is "$got" -1 "refuses an empty line"
was=$(system); { printf 'address 10.77.0.2\n'; for i in $(seq 0 1100); do echo "route 10.$((i / 250 + 100)).$((i % 250)).0/24"; done; } > /many
tell mesh0 "apply /many"; is "$got" -1 "refuses too many lines"; is "$(system)" "$was" "too many lines change nothing"
head -c 70000 /dev/zero > /big; tell mesh0 "apply /big"; is "$got" -1 "refuses more than 64 KB"; is "$(system)" "$was" "a too long text changes nothing"
state mesh0 "$base"; is "$got" 0 "still works after that"; kill9 mesh0; is "$(system)" "$before" "nothing is left"

echo "--- systemd-resolved"
printf '#!/bin/bash\necho "resolvectl $*" >> /log\n' > /usr/bin/resolvectl; chmod +x /usr/bin/resolvectl
up mesh0; state mesh0 "$base"; calls > /dev/null
state mesh0 "${base}dns 10.77.255.53 home.mesh other.mesh\n"; is "$got" 0 "names"
is "$(calls)" $'resolvectl status mesh0\nresolvectl domain mesh0 ~home.mesh ~other.mesh\nresolvectl dns mesh0 10.77.255.53' "calls for names"
state mesh0 "${base}dns 10.77.255.53 home.mesh other.mesh\n"; is "$(calls)" "" "no commands for the same names"
up mesh1; state mesh1 'address 10.88.0.2\ndns 10.88.255.53 work.mesh home.mesh third.mesh\n'; is "$got" 0 "names of a second mesh"
calls > /dev/null; state mesh1 'address 10.88.0.2\nroute 10.88.0.0/16\ndns 10.88.255.53 work.mesh home.mesh third.mesh\n'; is "$(calls | grep resolvectl)" "" "the names stay"
kill9 mesh1; up mesh1; calls > /dev/null; state mesh1 'address 10.88.0.2\ndns 10.88.255.53 work.mesh home.mesh third.mesh\n'
is "$(calls | grep domain)" "resolvectl domain mesh1 ~work.mesh ~third.mesh" "a name that a running mesh has stays there"; kill9 mesh1
state mesh0 "$base"; is "$(calls | grep -v 'mesh1')" "resolvectl revert mesh0" "names removed"; kill9 mesh0

echo "--- a program that does not end"
cat > slow.c <<'C'
#include "system.c"
int main(void) {
  char out[64]; static char in[300000]; long t = milliseconds();
  memset(in, 'x', sizeof in - 1);
  int a = run_with((char *[]){"/bin/sleep", "30", NULL}, NULL, out, sizeof out, 0), b = run_with((char *[]){"/bin/sleep", "30", NULL}, in, NULL, 0, 0);
  printf("%d %d %d\n", a, b, milliseconds() - t < 5000);
}
C
sed -i 's/SECONDS = 20/SECONDS = 1/' system.c; clang -std=c11 -w -I. slow.c -o slow 2>&1 | head -3; is "$(timeout 20 ./slow)" "-1 -1 1" "the time limit covers reading and writing"
}

exit_part() {
echo "--- exit"
lan wan0 203.0.113.2/24; $IP route replace default via 203.0.113.1 dev wan0; $IP addr add 2a01:db8:1::2/64 dev wan0 nodad; $IP -6 route replace default via 2a01:db8:1::1 dev wan0
wan_rules=$plain_rules
up mesh0
state mesh0 "${base}exit\n"; is "$got" 0 "exit"
has "$($IP route get 8.8.8.8)" "dev mesh0" "public traffic goes into the device"
has "$($IP route get 8.8.8.8 mark 0x626d)" "dev wan0" "marked traffic stays outside"
has "$($IP route get 192.168.50.9)" "dev lan0" "the local network stays outside"; has "$($IP route get 10.9.1.1)" "via 192.168.50.7" "a static route stays"
$IP -6 route get 2a00:1450::1 > /dev/null 2>&1; ok $((! $?)) "public IPv6 is refused"
refused 2a01:db8:1::7; ok $? "public IPv6 of the local network is refused"; has "$($IP -6 route get fe80::7 oif lan0)" "dev lan0" "link-local IPv6 stays"
is "$(cat /proc/sys/net/ipv4/conf/all/src_valid_mark)" 1 "src_valid_mark"
tell mesh0 bypass; is "$got" "0 626d 0" "bypass mark"
for a in 64:ff9b::101:101 2002::1 3fff::1 4000::1 fec0::1; do refused $a; ok $? "$a is refused"; done
for a in 10.1.1.1 172.16.1.1 100.64.0.9 169.254.169.254; do r=$($IP route get $a 2>&1); hasnt "$r" wan0 "$a does not follow the default route"; done
$IP route add 1.0.0.0/8 via 203.0.113.66 dev wan0; $IP route add 0.0.0.0/1 via 203.0.113.66 dev wan0; $IP route add 128.0.0.0/1 via 203.0.113.66 dev wan0
via 1.1.1.1 mesh0 && via 8.8.8.8 mesh0 && via 200.1.1.1 mesh0; ok $? "routes for /8 and /1 in the main table change nothing"
$IP -6 route add 2606:4700::/32 via 2a01:db8:1::66 dev wan0; $IP -6 route add 64:ff9b::/96 via 2a01:db8:1::66 dev wan0; refused 2606:4700::1111 && refused 64:ff9b::101:101; ok $? "routes for IPv6 in the main table change nothing"
tell wan0 got; tell mesh0 got
for a in 1.1.1.1 8.8.8.8 200.1.1.1; do tell mesh0 "udp $a"; done; for a in 2606:4700::1111 64:ff9b::101:101; do tell mesh0 "udp $a"; is "$got" refused "a packet to $a"; done; tell mesh0 "marked 9.9.9.9"
tell wan0 got; is "$got" "203.0.113.2>9.9.9.9" "only the marked packet leaves outside"; tell mesh0 got; is "$got" "10.77.0.2>1.1.1.1 10.77.0.2>8.8.8.8 10.77.0.2>200.1.1.1" "the others are in the device"
for r in 1.0.0.0/8 0.0.0.0/1 128.0.0.0/1; do $IP route del $r; done; $IP -6 route del 2606:4700::/32; $IP -6 route del 64:ff9b::/96
calls > /dev/null; state mesh0 "${base}exit\n"; is "$(calls)" "" "no commands for the same exit"
state mesh0 'address 10.78.0.2\nroute 10.77.0.0/16\nexit\n'; has "$($IP route get 8.8.8.8)" "dev mesh0" "exit after a new address"
$IP link set mesh0 down; $IP route get 8.8.8.8 > /dev/null 2>&1; ok $((! $?)) "public traffic is blocked while the device is down"; $IP link set mesh0 up
state mesh0 "$base"; is "$got" 0 "exit off"; has "$($IP route get 8.8.8.8)" "dev wan0" "public traffic is normal again"
state mesh0 "address 10.77.0.2\n"; no_block "no rule left"; state mesh0 "$base"; is "$(cat /proc/sys/net/ipv4/conf/all/src_valid_mark)" 0 "src_valid_mark is back"
for d in 'route replace default dev' 'ip rule add pref [0-9]+ not' 'rule add pref [0-9]+ to 10.0.0.0/8' '-6 rule add'; do
  echo "$d" > /deny; state mesh0 "${base}exit\n"; is "$got" -1 "exit fails: $d"
  r=$($IP route get 8.8.8.8 2>&1); hasnt "$r" "wan0" "public traffic does not leave outside the tunnel"
  for a in 2606:4700::1111 64:ff9b::101:101; do refused $a; ok $? "$a is refused after: $d"; done
  : > /deny; state mesh0 "${base}exit\n"; is "$got" 0 "exit works on the next try"; hasnt "$($IP route; $IP -6 route)" unreachable "the walls are gone"; state mesh0 "$base"
  has "$($IP route get 8.8.8.8)" "dev wan0" "normal again"
done
echo 1 > /proc/sys/net/ipv4/conf/default/rp_filter; state mesh0 "${base}exit\n"; is "$got" 0 "exit with a strict path filter"
has "$(ipt -t mangle -S)" "-A bm-out-mesh0 -p udp -m mark --mark 0x626d -j CONNMARK" "marks for the path filter"
state mesh0 "$base"; hasnt "$(ipt -t mangle -S)" "bm-" "marks are gone"; echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter
kill9 mesh0; no_block "no block after a mesh without an exit"

echo "--- the block stays"
leaks() { # leaks TEXT: sends from sockets without a mark
  tell wan0 got; for a in 8.8.8.8 2606:4700::1111 64:ff9b::1; do refused $a; ok $? "$a is refused $1"; done
  (exec 3<>/dev/udp/8.8.8.8/53 && echo x >&3) 2>/dev/null; tell wan0 got; is "$got" "-" "no packet leaves $1"
}
for how in kill9 finish; do
  up mesh0; state mesh0 "${base}exit\n"; : > /errors; $how mesh0; leaks "after $how"
  hasnt "$($IP link)" mesh0 "the device is gone"; via 192.168.50.9 lan0; ok $? "the local network works"; is "$(grep -c 'sudo mesh exit DIR off' /errors)" 1 "one line says how to lift it"; is "$(mark_setting)" 0 "src_valid_mark is back"
  up mesh0; leaks "while a new helper starts"; state mesh0 "${base}exit\n"; is "$got" 0 "exit again"; via 8.8.8.8 mesh0; ok $? "the new exit works"
  is "$($IP rule | grep -c fwmark)" 1 "the old block is gone"; state mesh0 "$base"; via 8.8.8.8 wan0; ok $? "an apply without exit lifts it"; $how mesh0; no_block "nothing is left"
done
up mesh0; state mesh0 "${base}exit\n"; tell mesh0 raw; gone 2; leaks "after a too long message"; kill -9 "${pid[mesh0]}"; gone 1
up mesh0; echo 'rule add pref [0-9]+ to' > /deny; state mesh0 "${base}exit\n"; is "$got" -1 "a new exit that fails"; : > /deny; r=$($IP route get 8.8.8.8 2>&1); hasnt "$r" wan0 "public traffic stays inside then"
state mesh0 "$base"; via 8.8.8.8 wan0; ok $? "the first apply without an exit lifts the old block"; finish mesh0; no_block "nothing is left of it"
up mesh0; state mesh0 "${base}exit\n"; kill_both -f 'driver mesh0'; gone 1; leaks "after kill -9 of both processes"
up mesh1; state mesh1 'address 10.88.0.2\nroute 10.88.0.0/16\n'; is "$got" 0 "another mesh starts beside the block"; leaks "after another mesh started"; finish mesh1; leaks "after the other mesh ended"
is "$(unblock)" 0 "unblock"; via 8.8.8.8 wan0; ok $? "public traffic is normal"; no_block "no rule is left"; is "$(unblock)" 0 "unblock with nothing to lift"; is "$(mark_setting)" 0 "unblock repairs src_valid_mark"
up mesh0; state mesh0 "${base}exit\n"; up mesh1; state mesh1 'address 10.88.0.2\nroute 10.88.0.0/16\nexit\n'; is "$($IP rule | grep -c fwmark)" 2 "a rule for each exit"
kill9 mesh1; is "$(unblock)" 0 "unblock beside a running mesh"; is "$($IP rule | grep -c fwmark)" 1 "only the block of the ended mesh is lifted"; via 8.8.8.8 mesh0; ok $? "the running exit stays"; finish mesh0; is "$(unblock)" 0 "unblock"

echo "--- only exit"
up mesh0; state mesh0 'exit\n'; is "$got" 0 "a text with only exit"; leaks "before the address is known"; tell mesh0 "udp 8.8.8.8"; is "$got" refused "a socket without a mark"; tell mesh0 "marked 9.9.9.9"; is "$got" sent "a marked socket"
tell wan0 got; while [ ! -e /stop ]; do (exec 3<>/dev/udp/8.8.8.8/53 && echo x >&3) 2>/dev/null; done & busy=$!
state mesh0 "${base}exit\ndns 10.77.255.53 home.mesh\n"; is "$got" 0 "the full text after it"; touch /stop; wait $busy; via 8.8.8.8 mesh0; ok $? "the exit works"; tell wan0 got; is "$got" "-" "no packet left in between"
kill9 mesh0; up mesh0; state mesh0 'exit\n'; finish mesh0; leaks "after a program that ended early"; is "$(unblock)" 0 "unblock after it"; no_block "nothing is left of only exit"
}

repair() {
echo "--- repair"
up mesh0; state mesh0 "${base}exit\n"; good=$(system); same() { [ "$(system)" = "$good" ]; }
again() { sleep 1.1; "$@"; soon 3 "restored after: $*" same; }
flush() { $IP rule flush; $IP rule add pref 32766 table main; $IP rule add pref 32767 table default; }
again flush
again $IP -6 rule del pref "$($IP -6 rule | sed -n 's/:.*fwmark.*//p')"
again $IP rule del pref 10000
again $IP rule del pref "$($IP rule | sed -n 's/:.*fwmark.*//p')"
again $IP route flush table $((0x626d0000 + $(cat /sys/class/net/mesh0/ifindex)))
again $IP route flush table $((0x646d0000 + $(cat /sys/class/net/mesh0/ifindex)))
again $IP -4 addr flush dev mesh0
again $IP link set mesh0 down
again $IP link set mesh0 mtu 1400
sysctl -qw net.ipv4.conf.all.src_valid_mark=0; state mesh0 "${base}exit\n"; is "$(mark_setting)" 1 "an apply restores src_valid_mark"
sleep 1.2; $IP rule del pref 10000; sleep 0.3; $IP rule del pref 10000 2>/dev/null; state mesh0 "${base}exit\n"; is "$got" 0 "the same text"; has "$($IP rule)" "10000:" "the same text restores the state at once"
sleep 2.5; calls > /dev/null; helper=$(pgrep -x driver -P "${pid[mesh0]}"); n=$(awk '/^voluntary/{print $2}' "/proc/$helper/status"); sleep 2.5
is "$(calls)" "" "no commands while everything matches"; is "$(awk '/^voluntary/{print $2}' "/proc/$helper/status")" "$n" "no wakeups while everything matches"
$IP route add 10.200.0.0/16 dev lan0; sleep 1.3; $IP route del 10.200.0.0/16; sleep 1.3; is "$(calls)" "" "no commands after changes that do not matter"
}

chains() {
echo "--- repair of chains"
up mesh0
echo 1 > /proc/sys/net/ipv4/conf/default/rp_filter
f="${base}exit\nforward 10.77.0.0/16 192.168.50.0/24\nforward 10.77.0.0/16 exit\n"; state mesh0 "$f"; is "$got" 0 "forward"; good=$(system)
wipe() { for t in filter nat mangle; do ipt -t $t -F; ipt -t $t -X; done; }
for t in filter nat mangle; do ipt -t $t -S; done > /chains
wipe; state mesh0 "$f"; is "$got" 0 "the same text after iptables -F and -X"
ours() { for t in filter nat mangle; do ipt -t $t -S; done | grep bm-; }; is "$(ours)" "$(grep bm- /chains)" "it restores the chains"
wipe; soon 13 "chains are restored within 10 s" eval '[ "$(ours)" = "$(grep bm- /chains)" ]'
ipt -I FORWARD 1 -j ACCEPT; ipt -A bm-fwd-mesh0 -j ACCEPT; state mesh0 "$f"; is "$(ipt -S FORWARD | sed -n 2,4p)" $'-A FORWARD -j bm-fwd-mesh0\n-A FORWARD -j bm-end-mesh0\n-A FORWARD -j ACCEPT' "our chains are the first again"; is "$(ours)" "$(grep bm- /chains)" "a foreign rule in our chain is gone"
sleep 1.1; echo 0 > /proc/sys/net/ipv4/conf/lan0/forwarding; soon 3 "forwarding is restored" eval '[ $(forwards lan0) = 1 ]'
state mesh0 "$base"; is "$(ours)" "" "no chain is left"
}

forward() {
echo "--- forward"
lan wan0 203.0.113.2/24; $IP route replace default via 203.0.113.1 dev wan0; lan lan2 192.168.60.1/24; lan lan3 192.168.70.1/24
$IP route add 10.9.0.0/16 via 192.168.60.7 2>/dev/null || $IP route replace 10.9.0.0/16 via 192.168.60.7
ipt -P FORWARD ACCEPT; ipt -F FORWARD; before=$(system)
up mesh0
base="${base}address6 $H::2\n"; f="${base}forward 10.77.0.0/16 192.168.60.0/24\nforward6 $H::/48 $W::/48\nforward 10.77.0.0/16 exit\n"
state mesh0 "$f"; is "$got" 0 "forward"
is "$(ipt -S FORWARD | sed -n 2,3p)" $'-A FORWARD -j bm-fwd-mesh0\n-A FORWARD -j bm-end-mesh0' "our chains are the first"
is "$(cat /proc/sys/net/ipv4/ip_forward) $(forwards mesh0)$(forwards lan2)$(forwards wan0) $(forwards lan3)$(forwards lan0)" "0 111 00" "only the interfaces in use forward"
drain() { for d in "${!in[@]}"; do tell "$d" got; done; }
try() { # try DEVICE FROM TO WHERE PACKET: WHERE is the device it leaves on, or none
  drain; tell "$1" "send $2 $3"; sleep 0.02; local all='' d
  for d in $(printf '%s\n' "${!in[@]}" | sort); do tell "$d" got; [ "$got" = - ] || [[ "$got" != *">$3"* ]] || all+="$d $got "; done
  is "${all% }" "${4:-}${5:+ $5}" "packet on $1 from $2 to $3"
}
try mesh0 10.77.0.9 192.168.60.7 lan2 "192.168.60.1>192.168.60.7"; try mesh0 10.77.0.9 9.9.9.9 wan0 "203.0.113.2>9.9.9.9"
try mesh0 10.77.0.9 10.9.0.1; try mesh0 10.77.0.9 192.168.70.7; try mesh0 10.77.0.9 192.168.50.7; try mesh0 10.66.0.9 192.168.60.7; try mesh0 10.66.0.9 9.9.9.9
$IP route add 168.63.129.16 via 192.168.60.7; $IP route add 168.63.129.16/32 dev wan0 metric 5; try mesh0 10.77.0.9 168.63.129.16; $IP route del 168.63.129.16; $IP route del 168.63.129.16
try mesh0 $H::9 $W::3 # no mesh with that range runs, and the default route must not get it
$IP -6 addr add 2a01:db8:60::1/64 dev lan2 nodad; $IP -6 route add $W::/48 via 2a01:db8:60::7 dev lan2; sleep 1.2; try mesh0 $H::9 $W::3; $IP -6 route del $W::/48; $IP -6 addr del 2a01:db8:60::1/64 dev lan2
try lan2 192.168.60.9 192.168.70.7; try lan2 192.168.60.9 10.77.0.3; try lan2 10.77.0.8 10.77.0.3; try wan0 8.8.4.4 192.168.60.9; try wan0 8.8.4.4 10.77.0.3
try lan2 10.88.0.8 10.77.0.3
calls > /dev/null; state mesh0 "$f"; hasnt "$(calls | grep -v -- ' -S ')" iptables "no change for the same forwards"
state mesh0 "${base}forward 10.77.0.0/16 192.168.60.0/24\n"; is "$got" 0 "fewer forwards"; is "$(forwards wan0)$(forwards lan2)" 01 "an interface that is not needed any more"
is "$(ipt -S FORWARD | grep -c bm-)" 2 "one jump for each chain"; try mesh0 10.77.0.9 9.9.9.9

echo "--- a second mesh"
w="address 10.88.0.2\nroute 10.88.0.0/16\naddress6 $W::2\n"
state mesh0 "$f"; up mesh1; state mesh1 "$w"; soon 3 "the bridge is set up when the mesh appears" eval 'ipt6 -S bm-fwd-mesh0 | grep -q "i mesh1 -o mesh0 -j ACCEPT"'
is "$(cat /proc/sys/net/ipv6/conf/all/forwarding) $(cat /proc/sys/net/ipv6/conf/lan0/forwarding /proc/sys/net/ipv6/conf/lan0/accept_ra | xargs)" "1 0 1" "IPv6 forwarding is on, and the other interfaces keep their settings"
try mesh0 $H::9 $W::3 mesh1 "$H::9>$W::3"; try mesh1 $W::3 $H::9 mesh0 "$W::3>$H::9"
try mesh0 10.77.0.9 10.88.0.3; try mesh1 10.88.0.3 10.77.0.9; try lan2 $W::3 $H::9; try lan2 $H::9 $W::3; try mesh0 $H::9 2a01:db8::7; try mesh0 $W::9 $W::3; try mesh1 10.88.0.3 192.168.60.7; try mesh1 10.88.0.3 9.9.9.9
sysctl -qw net.ipv4.ip_forward=1; sleep 1.3; try lan2 10.88.0.3 10.77.0.9; try wan0 10.77.0.9 10.77.0.3; try wan0 10.88.0.9 10.77.0.3
try lan2 192.168.60.9 192.168.70.7 lan3 "192.168.60.9>192.168.70.7"
sysctl -qw net.ipv4.ip_forward=0; soon 3 "forwarding is on again where it is needed" eval '[ $(forwards lan2) = 1 ]'
state mesh1 "${w}exit\nforward 10.88.0.0/16 exit\n"; sleep 1.2; try mesh0 $H::9 $W::3 mesh1 "$H::9>$W::3"; try mesh1 $W::3 $H::9 mesh0 "$W::3>$H::9"
try mesh0 10.77.0.9 9.9.9.9 # public traffic now leads into the other mesh
state mesh1 "$w"; sleep 1.2; try mesh0 10.77.0.9 9.9.9.9 wan0 "203.0.113.2>9.9.9.9"
state mesh1 "${w}forward 10.88.0.0/16 10.77.0.0/16\n"; is "$got" -1 "hiding devices behind this address in another mesh is refused"; state mesh0 "$base"; sleep 1.2; try mesh1 10.88.0.3 10.77.0.9; try mesh1 $W::3 $H::9
kill9 mesh1; state mesh0 "$f"; try mesh0 $H::9 $W::3; kill9 mesh0; is "$(system)" "$before" "everything is back"
}

several() {
echo "--- several meshes"
up mesh0; up mesh1; w='address 10.88.0.2\nroute 10.88.0.0/16\n'
state mesh1 "${w}exit\nforward 10.88.0.0/16 exit\n"; is "$got" 0 "second mesh"; state mesh0 "$base"
tell mesh0 ranges; is "$(tr ' ' '\n' <<< "$got" | sort | xargs)" "10.88.0.0/16 10.9.0.0/16 100.70.1.2/32 172.20.0.0/16 192.168.50.0/24" "used ranges"
via 10.77.0.3 mesh0; ok $? "the mesh without an exit keeps its range"; via 8.8.8.8 mesh1; ok $? "public traffic goes to the exit"
state mesh0 "${base}exit\nforward 10.77.0.0/16 192.168.50.0/24\n"; is "$got" 0 "two exits"
is "$($IP rule | grep -c 'not from all fwmark 0x626d')" 2 "a rule for each"; via 10.88.0.3 mesh1 && via 10.77.0.3 mesh0; ok $? "both ranges come before both exits"
kill9 mesh1; is "$(mark_setting)" 1 "src_valid_mark stays for the other mesh"
is "$(unblock)" 0 "unblock"; via 8.8.8.8 mesh0; ok $? "the other exit stays"; hasnt "$(system)" "mesh1" "nothing of the ended mesh is left"
state mesh0 "$base"; is "$(mark_setting)" 0 "src_valid_mark is back"

echo "--- shared settings"
need='forward 10.77.0.0/16 192.168.50.0/24\n'; other='forward 10.88.0.0/16 192.168.50.0/24\n'
for order in 'mesh0 mesh1' 'mesh1 mesh0'; do
  set -- $order; up mesh1; state mesh0 "$base$need"; state mesh1 "$w$other"; is "$(forwards lan0)" 1 "lan0 forwards"
  if [ "$1" = mesh0 ]; then state mesh0 "$base"; else kill9 mesh1; fi
  is "$(forwards lan0)" 1 "it stays while $2 needs it"
  if [ "$1" = mesh0 ]; then kill9 mesh1; else state mesh0 "$base"; fi
  is "$(forwards lan0)" 0 "it is back after both"
done
state mesh0 "$base$need"; sysctl -qw net.ipv4.ip_forward=1; state mesh0 "$base"; is "$(forwards lan0)" 1 "forwarding that was switched on for all interfaces stays"; sysctl -qw net.ipv4.ip_forward=0
sysctl -qw net.ipv4.conf.lan0.forwarding=1; state mesh0 "$base$need"; hasnt "$(ipt -S bm-end-mesh0)" "-i lan0" "no extra rule where the administrator forwards"; state mesh0 "$base"; is "$(forwards lan0)" 1 "forwarding of the administrator stays"; sysctl -qw net.ipv4.conf.lan0.forwarding=0
state mesh0 "$base${need}exit\n"; is "$(forwards lan0)$(mark_setting)" 11 "settings are on"; is "$(stat -c '%a %u' /run/blood-mesh)" "700 0" "the folder is private"
kill_both -x driver; gone 0; is "$(forwards lan0)$(mark_setting)" 11 "kill -9 of both leaves them on"; up mesh0; soon 3 "the next start repairs them" eval '[ "$(forwards lan0)$(mark_setting)" = 00 ]'; state mesh0 "$base"; kill9 mesh0
is "$(system)" "$before" "everything is back"
mv /run/blood-mesh /run/x; mkdir /tmp/evil; chmod 777 /tmp/evil; ln -s /tmp/evil /run/blood-mesh
up mesh0; state mesh0 "$base$need"; is "$got" -1 "no change without a safe place to remember it"; is "$(forwards lan0)" 0 "lan0 does not forward"; is "$(ls /tmp/evil)" "" "a symlink is not followed"; kill9 mesh0; rm /run/blood-mesh; mv /run/x /run/blood-mesh
}

cleanup() {
echo "--- cleanup"
base="${base}address6 $H::2\n"; f="${base}forward 10.77.0.0/16 192.168.50.0/24\nforward6 $H::/48 $W::/48\nforward 10.77.0.0/16 exit\n"
full="${f}route 10.88.0.0/16\nexit\n"
up mesh0; state mesh0 "$full"; is "$got" 0 "everything at once"; kill9 mesh0; is "$(unblock)" 0 "unblock"; is "$(system)" "$before" "everything is back after kill -9"
up mesh0; state mesh0 "$full"; finish mesh0; is "$(unblock)" 0 "unblock"; is "$(system)" "$before" "everything is back after a normal end"
# The device can belong to the administrator and stay.
sysctl -qw net.ipv6.conf.default.disable_ipv6=1 # no link-local address, which the kernel adds on its own
$IP tuntap add mesh2 mode tun; $IP addr add 10.77.0.2/16 dev mesh2; $IP link set mesh2 up; sleep 0.2; preset=$(system)
up mesh2; calls > /dev/null; state mesh2 "$base"; is "$got" 0 "device with an address"; hasnt "$(calls)" "ip addr" "the address of the administrator stays"
state mesh2 "$full"; is "$got" 0 "everything on that device"; kill9 mesh2; refused 8.8.8.8; ok $? "the block stays with the device"; is "$(unblock)" 0 "unblock"; sleep 0.2; is "$(system)" "$preset" "the device is as before"
# Both processes killed: the next start on the same system cleans up.
up mesh2; state mesh2 "$full"; kill_both -x driver; gone 0; has "$(system)" "bm-fwd-mesh2" "rest of a killed helper"
up mesh2; refused 8.8.8.8 || via 8.8.8.8 mesh2; ok $? "still blocked"; state mesh2 "$base"; is "$got" 0 "start after that"; kill9 mesh2
$IP link set mesh2 mtu 1500; is "$(system)" "$preset" "a killed helper leaves only the MTU"
up mesh2; state mesh2 "$full"; kill_both -x driver; gone 0; is "$(unblock)" 0 "unblock"; $IP link del mesh2
up mesh0; state mesh0 "$base"; kill9 mesh0; is "$(system)" "$before" "the chains of a device that is gone are removed by any helper"
}

[ "$INSIDE" = exit ] && exit_part || "$INSIDE"
grep -v 'by hand\|File exists\|Network is\|the system refused\|stays blocked' /errors | sort | uniq -c | head -40
[ $failed = 0 ] && echo "ok    $INSIDE: $passed checks" || { echo "failed $INSIDE, $passed checks passed"; exit 1; }
