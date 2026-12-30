#!/usr/bin/env bash
# Tests names, several meshes on one machine, gateways and exits. Usage: networks.sh PART path/to/linux/mesh
#   names   the resolver of a mesh, `mesh status`
#   two     one device in two meshes, also when both use the same range
#   bridge  a gateway between two meshes, also when both use the same range
#   lan     a gateway to a private network
#   rules   single ports between devices of isolated segments, also behind a gateway
#   ipv6    addresses under fd00::/8 between devices, direct and through the relay
#   exit    internet traffic through another device; 203.0.113.0/24 plays the internet
# Set SPARSE=1 to run these tests with sparse network maps.
# On a Linux host run it as root: the containers create the network files as root.
# Everything runs in local containers named bmt-net-PART-*, removed at the end. Parts can run at the same time.
# shellcheck disable=SC2015,SC2016  # `test && r=0 || r=1`, and Perl in single quotes
set -euo pipefail   # so no `cmd | grep -q`: it stops cmd early, which counts as a failure
part=${1:-} img=blood-mesh-build
case $part in names) n=30;; two) n=31;; bridge) n=32;; lan) n=34;; exit) n=36;; rules) n=38;; ipv6) n=41;; *) echo "usage: networks.sh names|two|bridge|lan|rules|exit|ipv6 MESH"; exit 2;; esac
bin=$(realpath "$2") p=bmt-net-$part net=172.31.$n server=172.31.$n.10 n0=$n
work=$(mktemp -d); failed=0
clean() { docker ps -aq --filter "label=$p" | xargs -r docker rm -f >/dev/null; docker network ls -q --filter "label=$p" | xargs -r docker network rm >/dev/null; }
finish() {
  local rc=$? c; [ $rc = 0 ] && [ ! -e "$work/failed" ] || failed=1
  if [ $failed != 0 ]; then for c in $(docker ps -a --filter "label=$p" --format '{{.Names}}' | sort); do echo "--- $c"; docker logs --tail 25 "$c" 2>&1 || true; done; fi
  clean; rm -rf "$work"
}
trap finish EXIT
clean
check() { if [ "$1" = 0 ]; then echo "ok    $part: $2"; else echo "FAIL  $part: $2"; failed=1; : > "$work/failed"; fi; }
now() { perl -MTime::HiRes=time -e 'printf "%.1f", time'; }
since() { perl -e 'printf "%.1f", $ARGV[0]-$ARGV[1]' "$(now)" "$1"; }
in_() { docker exec "$p-$1" "${@:2}"; }   # in_ CONTAINER COMMAND...

# --- programs in the containers ---
mkdir "$work/t"
# Every container answers on TCP port 9000: it reads 1 MiB, checks it, and returns its own name, the address
# it sees and the same data.
cat > "$work/t/tcpd.pl" <<'E'
use IO::Socket::IP;
my $data = pack "N*", 0 .. 262143;
my $s = IO::Socket::IP->new(Listen => 16, LocalHost => "::", LocalPort => 9000, V6Only => 0, ReuseAddr => 1, GetAddrInfoFlags => 0) or die "port 9000: $@";
$SIG{CHLD} = "IGNORE";
while (1) {
  my $c = $s->accept or next;
  if (fork) { close $c; next }
  alarm 20; local $/;
  my $got = <$c>; my $from = $c->peerhost; $from =~ s/^::ffff://;
  print $c $got eq $data ? "$ENV{NAME} $from\n$data" : "damaged\n";
  close $c; exit;
}
E
# tcp.pl IP: prints "NAME ADDRESS" from tcpd.pl, "none" without a connection, "stalled" or "damaged".
cat > "$work/t/tcp.pl" <<'E'
use IO::Socket::IP;
my $data = pack "N*", 0 .. 262143;
$SIG{PIPE} = "IGNORE"; $SIG{ALRM} = sub { print "stalled"; exit };
my $c = IO::Socket::IP->new(PeerHost => $ARGV[0], PeerPort => 9000, Timeout => 3, GetAddrInfoFlags => 0) or do { print "none"; exit };
alarm 15; print $c $data; $c->shutdown(1);
my $who = <$c>; local $/; my $back = <$c>;
chomp $who; print defined $back && $back eq $data ? $who : "damaged";
E
# Every container also answers on TCP port 9001 and on the UDP ports 9002 and 9003, from there or from a new port.
cat > "$work/t/portd.pl" <<'E'
use IO::Socket::IP;
my @any = (LocalHost => "::", V6Only => 0, GetAddrInfoFlags => 0);
if (!fork) { my $s = IO::Socket::IP->new(@any, Listen => 16, LocalPort => 9001, ReuseAddr => 1) or die; while (1) { my $c = $s->accept or next; print $c "open\n"; close $c } }
for my $port (9002, 9003) {
  next if fork;
  my $s = IO::Socket::IP->new(@any, LocalPort => $port, Proto => "udp") or die;
  my $other = IO::Socket::IP->new(@any, LocalPort => 0, Proto => "udp") or die;
  while (1) { my $from = $s->recv(my $m, 100) // next; $m eq "elsewhere" ? $other->send("open", 0, $from) : $s->send("open", 0, $from) }
}
sleep;
E
# port.pl tcp|udp IP PORT [TEXT]: prints "open" after an answer, else "none" within 2 s.
cat > "$work/t/port.pl" <<'E'
use IO::Socket::IP; use Socket qw(:addrinfo SOCK_DGRAM);
$SIG{ALRM} = sub { print "none"; exit }; alarm 2; $| = 1;
if ($ARGV[0] eq "udp") {
  # Not bound to one sender, so that an answer from another port counts too.
  my (undef, $to) = getaddrinfo($ARGV[1], $ARGV[2], {flags => AI_NUMERICHOST, socktype => SOCK_DGRAM});
  socket(my $c, $to->{family}, SOCK_DGRAM, 0) or die; send($c, $ARGV[3] // "x", 0, $to->{addr});
  recv($c, my $m, 100, 0); print $m || "none";
} else {
  my $c = IO::Socket::IP->new(PeerHost => $ARGV[1], PeerPort => $ARGV[2], GetAddrInfoFlags => 0) or do { print "none"; exit };
  print <$c> ? "open" : "none";
}
E
# dns.pl SERVER NAME TYPE: prints the address in the answer, else its code, or "none" after 2 s.
cat > "$work/t/dns.pl" <<'E'
use IO::Socket::INET;
my ($server, $name, $type) = @ARGV;
my $s = IO::Socket::INET->new(PeerAddr => $server, PeerPort => 53, Proto => "udp") or do { print "none"; exit };
my $id = int rand 65536;
my $question = join("", map { pack "C/a*", $_ } split /\./, $name) . "\0" . pack("n2", $type eq "AAAA" ? 28 : 1, 1);
$s->send(pack("n6", $id, 0x100, 1, 0, 0, 0) . $question);
$SIG{ALRM} = sub { print "none"; exit }; alarm 2;
my $m;
do { defined $s->recv($m, 4096) or do { print "none"; exit } } until length $m >= 12 && unpack("n", $m) == $id;
my (undef, $flags, undef, $answers) = unpack "n4", $m;
if (!($flags & 0x8000) || substr($m, 12, length $question) ne $question) { print "wrong question in the answer"; exit }
my $at = 12 + length $question;
for (1 .. $answers) {
  while ((my $l = ord substr $m, $at, 1) > 0) { if ($l >= 0xc0) { $at++; last } $at += $l + 1 }
  my ($t, undef, undef, $len) = unpack "nnNn", substr $m, $at + 1, 10;
  if ($t == 1 && $len == 4) { print join ".", unpack "C4", substr $m, $at + 11, 4; exit }
  if ($t == 28 && $len == 16) { print Socket::inet_ntop(Socket::AF_INET6(), substr $m, $at + 11, 16); exit }
  $at += 11 + $len;
}
my %codes = (0 => "NOERROR", 1 => "FORMERR", 2 => "SERVFAIL", 3 => "NXDOMAIN", 4 => "NOTIMP", 5 => "REFUSED");
print $codes{$flags & 15} // "code " . ($flags & 15);
E
# The first program of every container. ROLE is device, server or plain, MESHES a list of NAME:PORT.
# A device keeps its folder in the container: file modes and sockets work there, and it survives a restart.
cat > "$work/t/start.sh" <<'E'
ip route del default 2>/dev/null   # nothing may reach the real network
eval "$SETUP"
perl /w/t/tcpd.pl &
perl /w/t/portd.pl &
for m in $MESHES; do
  name=${m%:*} port=${m#*:}
  mkdir -p /d; [ -d "/d/$name" ] || { cp -r "/w/$name/$NAME" "/d/$name"; chown -R 1000:1000 "/d/$name"; }
  if [ "$ROLE" = server ]; then
    (while :; do cmp -s "/w/$name/server/network.map" "/d/$name/network.map" || { cp "/w/$name/server/network.map" "/d/$name/new"; chown 1000:1000 "/d/$name/new"; mv "/d/$name/new" "/d/$name/network.map"; }; sleep 0.1; done) &
    /mesh server "/d/$name" "$port" 2>&1 | sed -u "s/^/$name: /" & continue
  fi
  /mesh up "/d/$name" "$SERVER:$port" "$name" 2>&1 | sed -u "s/^/$name: /" &
  # The next mesh must see this one's IPv4 range.
  for _ in $(seq 100); do [ -n "$(ip -4 -o addr show dev "$name" 2>/dev/null)" ] && break; sleep 0.1; done
done
while :; do sleep 60; done
E

# --- networks and containers ---
declare -A port=()
subnet() { docker network create --label "$p" --subnet "$2.0/24" "${@:3}" "$p-$1" >/dev/null; }   # subnet NAME PREFIX OPTIONS...
mesh() { in_ admin /mesh "$@"; }
# network MESH DEVICE[=SEGMENTS]...
network() {
  local m=$1 d; port[$m]=$((51820 + ${#port[@]})); mkdir -p "$work/$m"
  for d in server "${@:2}"; do d=${d%%=*}; mkdir "$work/$m/$d"; mesh keygen "/w/$m/$d" > "$work/$m/$d.card"; done
  mesh init "/w/$m/admin" "$m" "$(cat "$work/$m/server.card")" >/dev/null
  if [ "${SPARSE:-0}" = 1 ]; then mesh sparse "/w/$m/admin" >/dev/null; fi
  for d in "${@:2}"; do
    if [ "${d#*=}" = "$d" ]; then mesh add "/w/$m/admin" "$d" "$(cat "$work/$m/$d.card")" >/dev/null
    else mesh add "/w/$m/admin" "${d%%=*}" "$(cat "$work/$m/${d%%=*}.card")" "${d#*=}" >/dev/null; fi
  done
  for d in server "${@:2}"; do cp "$work/$m"/admin/{admin.pub,network.map} "$work/$m/${d%%=*}/"; done
}
# change MESH COMMAND ARGS...: an admin command, handed to the server. Sets `version`.
version=0
change() {
  local out; out=$(mesh "$2" "/w/$1/admin" "${@:3}"); version=$(sed -n 's/^map version \([0-9]*\).*/\1/p' <<<"$out")
  cp "$work/$1/admin/network.map" "$work/$1/server/new"; mv "$work/$1/server/new" "$work/$1/server/network.map"
}
logged() { # logged CONTAINER TEXT SECONDS
  local s=$SECONDS; while [ $((SECONDS - s)) -le "$3" ]; do docker logs "$p-$1" 2>&1 | grep -x "$2" >/dev/null && return 0; sleep 0.2; done; return 1; }
# follow MESH CONTAINER...: waits until the devices use the last change.
follow() { local c; for c in "${@:2}"; do logged "$c" "$1: map version $version" 10 || check 1 "$c did not get version $version of $1 within 10 s"; done; sleep 0.5; }
# box NAME ROLE "MESH..." SETUP "NETWORK=IP..." DOCKER_OPTIONS...
box() {
  local m list="" first=${5%% *} more; more=${5#"$first"}
  for m in $3; do list="$list $m:${port[$m]}"; done
  docker create --label "$p" --name "$p-$1" --hostname "$1" --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 --network "$p-${first%=*}" --ip "${first#*=}" \
    -e NAME="$1" -e ROLE="$2" -e MESHES="$list" -e SETUP="$4" -e SERVER="$server" -v "$bin":/mesh:ro -v "$work":/w"$([ "$2" = server ] || echo :ro)" \
    "${@:6}" $img bash /w/t/start.sh >/dev/null
  for m in $more; do docker network connect --ip "${m#*=}" "$p-${m%=*}" "$p-$1"; done
  docker start "$p-$1" >/dev/null
}
docker run -d --label "$p" --name "$p-admin" --network none -v "$bin":/mesh:ro -v "$work":/w $img sleep 900 >/dev/null

# --- measurements ---
# wait_ping FROM IP up|down SECONDS: seconds until pings start or stop
wait_ping() {
  local t s; t=$(now); s=$SECONDS
  while [ $((SECONDS - s)) -le "$4" ]; do
    if in_ "$1" ping -n -c 1 -W 0.3 "$2" >/dev/null 2>&1; then [ "$3" = up ] && { since "$t"; return 0; }
    else [ "$3" = down ] && { since "$t"; return 0; }; fi
    sleep 0.1
  done
  echo never; return 1
}
reach() { local r=0 t; t=$(wait_ping "$1" "$2" up "${4:-15}") || r=1; check $r "$3 ($2, ${t}s)"; }
gone() { local r=0 t; t=$(wait_ping "$1" "$2" down 10) || r=1; check $r "$3 ($2, ${t}s)"; }
# apart FROM IP TEXT: no ping of 10 gets through. Only meaningful once FROM reaches something else.
apart() {
  local out got r; out=$(in_ "$1" sh -c 'ping -n -c 10 -i 0.2 -W 1 "$1" 2>&1 || true' sh "$2") || true
  got=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' <<<"$out")
  case $out in *"Network is unreachable"*) got=${got:-0};; esac   # ping prints no summary then
  [ "$got" = 0 ] && r=0 || r=1; check $r "$3 ($2, ${got:-?} of 10 pings)"
}
tcp() { in_ "$1" perl /w/t/tcp.pl "$2" || echo "failed"; }
# until_is SECONDS WANTED COMMAND...: repeats COMMAND until it prints a text that matches WANTED. Prints the last text.
until_is() {
  local s=$SECONDS got; while :; do got=$("${@:3}"); [[ $got =~ ^($2)$ ]] && { echo "$got"; return 0; }
  [ $((SECONDS - s)) -lt "$1" ] || { echo "$got"; return 1; }; sleep 0.3; done
}
# sees FROM IP "NAME ADDRESS" TEXT [SECONDS]: 1 MiB goes both ways over TCP, and the machine NAME sees FROM as ADDRESS.
sees() { local r=0 t got; t=$(now); got=$(until_is "${5:-10}" "${3//./\\.}" tcp "$1" "$2") || r=1; check $r "$4 (TCP to $2: '$got', $(since "$t")s)"; }
closed() { local got r; got=$(tcp "$1" "$2"); [ "$got" = none ] && r=0 || r=1; check $r "$3 (TCP to $2: '$got')"; }
# port FROM KIND IP PORT open|none TEXT [DATA]
ask_port() { in_ "$1" perl /w/t/port.pl "${@:2}" || echo "failed"; }
port() {
  local r=0 got
  if [ "$5" = open ]; then got=$(until_is 10 open ask_port "${@:1:4}") || r=1; else got=$(ask_port "${@:1:4}" ${7:+"$7"}); [ "$got" = none ] || r=1; fi
  check $r "$6 ($2 $3:$4: $got)"
}
resolve() { in_ "$1" perl /w/t/dns.pl "$2" "$3" "${4:-A}" || echo "failed"; }   # resolve FROM RESOLVER NAME [TYPE]
# answers FROM RESOLVER NAME WANTED TEXT [TYPE]
answers() { local r=0 t got; t=$(now); got=$(until_is 10 "$4" resolve "$1" "$2" "$3" "${6:-A}") || r=1; check $r "$5 ($3 ${6:-A}: $got, $(since "$t")s)"; }
status() { in_ "$1" /mesh status "/d/$2" 2>&1 || echo "failed"; }
# json FROM MESH EXPRESSION: a value from `mesh status json`. The image has no JSON::PP, so this machine's Perl reads it.
json() {
  local out; out=$(in_ "$1" /mesh status "/d/$2" json 2>/dev/null | perl -MJSON::PP -e '
    $s = decode_json(join "", <STDIN>);
    sub peer { my $n = shift; (grep { $_->{name} eq $n } @{$s->{peers}})[0] || {} }
    sub route { my $n = shift; (grep { $_->{name} eq $n } @{$s->{routes}})[0] || {} }
    $v = eval $ARGV[0]; die $@ if $@; print ref $v eq "ARRAY" ? join(",", @$v) : $v // "missing"' "$3" 2>/dev/null) || out="no valid JSON"
  echo "$out"
}
# v6 MESH DEVICE: its address, which is the same everywhere. v4 FROM MESH DEVICE: its stand-in on FROM.
# net4 FROM MESH: the first two numbers of all stand-ins on FROM.
v6() { until_is 25 "fd[0-9a-f:]+" json "$2" "$1" '$s->{address6}' || true; }
v4() {
  if [ "$1" = "$3" ]; then until_is 25 "10\.[0-9.]+" json "$1" "$2" '$s->{address}' || true
  else until_is 25 "10\.[0-9.]+" resolve "$1" "$(net4 "$1" "$2").255.253" "$3.$2.mesh" || true; fi
}
net4() { local r; r=$(until_is 25 "10\.[0-9]+\.0\.0/16" json "$1" "$2" '$s->{range}') || true; echo "${r%.0.0/16}"; }
# shows FROM MESH EXPRESSION WANTED TEXT [SECONDS]
shows() { local r=0 t got; t=$(now); got=$(until_is "${6:-10}" "$4" json "$1" "$2" "$3") || r=1; check $r "$5 ('$got', $(since "$t")s)"; }
same() { local r; [ "$1" = "$2" ] && r=0 || r=1; check $r "$3 ('$1'$([ "$1" = "$2" ] || echo ", expected '$2'"))"; }   # same GOT WANTED TEXT
# counter FROM CHAIN SOURCE DESTINATION: starts to count packets. counted: how many so far.
tables() { case $1 in *:*) echo ip6tables;; *) echo iptables;; esac; }
counter() { in_ "$1" "$(tables "$3")" -I "$2" -s "$3" -d "$4" -j ACCEPT; }
counted() { in_ "$1" "$(tables "$3")" -vS "$2" | perl -ne 'BEGIN { ($s, $d) = splice @ARGV, 0, 2 } $n = $1 if m{-s \Q$s\E/\d+ -d \Q$d\E/\d+ -c (\d+)}; END { print $n + 0 }' "$3" "$4"; }

names() {
  subnet main $net
  network home a=all b=web c=db
  box server server home "" main=$net.10
  box a device home "" main=$net.21; box b device home "" main=$net.22; box c device home "" main=$net.23
  local mode text A B C n dns dnsb A4 B4 C4
  A=$(v6 home a) B=$(v6 home b) C=$(v6 home c) n=$(net4 a home); dns=$n.255.253 dnsb=$(net4 b home).255.253
  reach a "$B" "a reaches b"; reach a "$C" "a reaches c"
  answers a "$dns" b.home.mesh "$B" "a resolves b" AAAA
  answers a "$dns" b.home.mesh "$n\.[0-9.]+" "and gets a stand-in for IPv4 programs"
  A4=$(v4 a home a) B4=$(v4 a home b) C4=$(v4 a home c)
  answers a "$dns" B.Home.MESH "$B" "capital letters make no difference" AAAA
  answers a "$dns" a.home.mesh "$A4" "a resolves itself"; answers a "$dns" a.home.mesh "$A" "also over IPv6" AAAA
  answers a "$dns" server.home.mesh "fd[0-9a-f:]+" "a resolves the server" AAAA
  reach a "$B4" "a reaches b at its stand-in"; reach a "$C4" "and c"
  sees a "$B" "b $A" "TCP over IPv6"; sees a "$B4" "b $(v4 b home a)" "TCP over IPv4: b sees its own stand-in for a"
  answers a "$dns" nobody.home.mesh NXDOMAIN "an unknown name does not exist"
  answers a "$dns" example.com REFUSED "names outside the mesh are refused"
  answers b "$dnsb" a.home.mesh "$A" "b resolves a" AAAA
  answers b "$dnsb" c.home.mesh NXDOMAIN "b shares no segment with c and cannot resolve it"

  mode=$(in_ a stat -c '%a %F' /d/home/control 2>&1 || true); same "$mode" "600 socket" "only the owner can open the control socket"
  text=$(status a home)
  [[ $text == *home* && $text == *"$A"* && $text == *"$A4"* && $text == *"$B"* && $text == *"$B4"* && $text == *web* ]] && r=0 || r=1; check $r "mesh status shows the network, a, b and its segment ('$(head -1 <<<"$text")')"
  shows a home 'join " ", @$s{qw(network name address address6 range mesh_range)}, $s->{exit} // "no exit"' "home a $A4 $A $n\.0\.0/16 fd[0-9a-f:]+/48 no exit" "status json describes a"
  shows a home '$s->{server_connected} ? "connected" : "not connected"' connected "status json: server"
  shows a home 'join " ", sort map { "$_->{name}=$_->{address6}=$_->{address}" } @{$s->{peers}}' "b=$B=$B4 c=$C=$C4" "status json: the peers of a"
  shows b home 'join " ", sort map { $_->{name} } @{$s->{peers}}' a "status json: b knows only a"
  shows a home 'peer("b")->{segments}' web "status json: the segment of b"
  shows a home 'peer("b")->{path}' "direct 172\.31\.$n0\.22:[0-9]+" "status json: the path to b"
  in_ a iptables -I OUTPUT -d $net.22 -j DROP; in_ b iptables -I OUTPUT -d $net.21 -j DROP
  shows a home 'peer("b")->{path}' relay "direct path blocked: status json shows the relay" 20
  reach a "$B" "a reaches b through the relay"
  docker pause $p-c >/dev/null
  shows a home 'peer("c")->{path}' offline "c stopped: status json shows it as offline" 40
  docker unpause $p-c >/dev/null

  change home revoke b
  answers a "$dns" b.home.mesh NXDOMAIN "b revoked: its name disappears"
  shows a home 'peer("b")->{name}' missing "b revoked: status json does not list it"
  answers a "$dns" c.home.mesh "$C4" "c still has its name"
  in_ a /mesh status /d/nothing >/dev/null 2>&1 && r=1 || r=0; check $r "mesh status fails when no mesh runs for the folder"
}

ipv6() {
  local A B C A4 B4 got k
  subnet main $net
  network home a=web b=web c=db off=web
  box server server home "" main=$net.10; box a device home "" main=$net.21; box b device home "" main=$net.22; box c device home "" main=$net.23
  box off device home "" main=$net.24 --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1
  A=$(v6 home a) B=$(v6 home b) C=$(v6 home c)
  [[ $A == fd* && $B == fd* && $A != "$B" && $(cut -d: -f1-3 <<<"$A") = "$(cut -d: -f1-3 <<<"$B")" ]] && k=0 || k=1; check $k "a and b have their own addresses in one /48 ($A, $B)"
  # With on-demand discovery a lists b after the first packet.
  if [ "${SPARSE:-0}" = 1 ]; then reach a "$B" "a looks up b"; fi
  shows a home 'peer("b")->{address6}' "$B" "a computes the same address for b as b itself"
  reach a "$B" "a reaches b"; reach b "$A" "b reaches a"
  got=$(in_ a ping -n -c 20 -i 0.1 -W 1 "$B" | sed -n 's/.* \([0-9]*\) received.*/\1/p'); same "$got" 20 "20 pings"
  got=$(in_ a ping -n -c 5 -i 0.1 -W 1 -M do -s 1232 "$B" | sed -n 's/.* \([0-9]*\) received.*/\1/p'); same "$got" 5 "5 pings of 1280 bytes, the full MTU"
  B4=$(v4 a home b)
  got=$(in_ a ping -n -c 5 -i 0.1 -W 1 -M do -s 1252 "$B4" | sed -n 's/.* \([0-9]*\) received.*/\1/p'); same "$got" 5 "5 pings of 1280 bytes to the stand-in"
  docker exec -d "$p-b" iperf3 -s; sleep 0.5
  got=$(in_ a iperf3 -6 -c "$B" -t 3 -f m 2>&1 | awk '/receiver/{print $7}'); [ -n "$got" ] && k=0 || k=1; check $k "TCP over IPv6, ${got:-none} Mbit/s"
  got=$(in_ a iperf3 -c "$B4" -t 3 -f m 2>&1 | awk '/receiver/{print $7}'); [ -n "$got" ] && k=0 || k=1; check $k "TCP over IPv4 stand-ins, ${got:-none} Mbit/s"
  apart a "$C" "no shared segment: a does not reach c"
  in_ a ip -6 addr add "${A%:*}:1" dev home nodad
  got=$(in_ a ping -n -c 5 -i 0.2 -W 1 -I "${A%:*}:1" "$B" 2>&1 | sed -n 's/.* \([0-9]*\) received.*/\1/p' || true); same "$got" 0 "pings from an address that is not a's own do not arrive"
  in_ a ip -6 addr del "${A%:*}:1" dev home
  A4=$(v4 off home a); reach off "$A4" "a device with IPv6 switched off reaches a at its stand-in"
  reach a "$(v4 a home off)" "and a reaches it the same way"; sees a "$(v4 a home off)" "off $A4" "TCP to it"
  answers off "$(net4 off home).255.253" a.home.mesh NOERROR "its resolver gives no IPv6 address, which it could not use" AAAA
  got=$(docker logs "$p-off" 2>&1 | grep -c 'IPv6 is off' || true); same "$got" 1 "it says so once"
  in_ a iptables -I OUTPUT -d $net.22 -j DROP; in_ b iptables -I OUTPUT -d $net.21 -j DROP
  shows a home 'peer("b")->{path}' relay "direct path blocked: the relay takes over" 20
  reach a "$B" "a reaches b through the relay"; reach a "$B4" "and at its stand-in"
  change home isolate web on; follow home a b
  apart a "$B" "isolated segment: a does not reach b"; apart a "$B4" "nor at its stand-in"
  change home isolate web off; follow home a b; reach a "$B" "open again"
  change home revoke b; gone a "$B" "b revoked"; apart a "$B4" "nor at its stand-in"
}

two() {
  subnet main $net
  network home h d e; network work w d; network lab l e
  box server server "home work lab" "" main=$net.10
  box h device home "" main=$net.21 & box w device work "" main=$net.22 & box l device lab "" main=$net.23 & wait
  box d device "home work" "" main=$net.24 & box e device "home lab" "" main=$net.25 & wait
  local H Dh W Dw a b l4 again text
  H=$(v6 home h) Dh=$(v6 home d) W=$(v6 work w) Dw=$(v6 work d)
  [ "$(cut -d: -f1-3 <<<"$H")" != "$(cut -d: -f1-3 <<<"$W")" ] && r=0 || r=1; check $r "every mesh has its own IPv6 range"
  reach d "$H" "d reaches h in home"; reach d "$W" "d reaches w in work at the same time"
  sees d "$H" "h $Dh" "h sees d's address in home"; sees d "$W" "w $Dw" "w sees d's address in work"
  sees h "$Dh" "d $H" "h reaches d"; sees w "$Dw" "d $W" "w reaches d"
  answers d "$(net4 d home).255.253" h.home.mesh "$H" "d resolves h" AAAA; answers d "$(net4 d work).255.253" w.work.mesh "$W" "d resolves w" AAAA
  if [ "${SPARSE:-0}" = 1 ]; then reach d "$(v6 home e)" "d reaches e in home"; fi
  shows d home 'join " ", @$s{qw(network address6)}, map { $_->{name} } grep { $_->{path} ne "offline" } @{$s->{peers}}' "home $Dh (h e|e h)" "status of home on d"
  shows d work 'join " ", @$s{qw(network address6)}, map { $_->{name} } grep { $_->{path} ne "offline" } @{$s->{peers}}' "work $Dw w" "status of work on d"

  a=$(net4 e home) b=$(net4 e lab); [ "$a" != "$b" ] && r=0 || r=1; check $r "e: each mesh has its own range of stand-ins ($a, $b)"
  l4=$(v4 e lab l); reach e "$l4" "e reaches l at its stand-in"; sees e "$l4" "l $(v4 l lab e)" "l sees its own stand-in for e"
  reach e "$(v4 e home h)" "e reaches h at its stand-in"
  text=$(status e lab); [[ $text == *"$b.0.0/16"* ]] && r=0 || r=1; check $r "mesh status names the range"
  sleep 1.2   # new stand-ins are saved within a second
  docker restart -t 0 $p-e >/dev/null
  reach e "$l4" "e restarted: it reaches l at the same stand-in" 25
  again=$(net4 e lab); same "$again" "$b" "e restarted: the same range"
  reach e "$H" "e restarted: it reaches h in home"
}

bridge() {
  subnet main $net
  # a and g share segment web, a and z share segment db.
  network home a=web,db g=web z=db; network work b g
  box server server "home work" "" main=$net.10
  box a device home "" main=$net.21 & box z device home "" main=$net.22 & box b device work "" main=$net.23 &
  # Privileged, because mesh itself must switch forwarding on.
  box g device "home work" "" main=$net.24 --privileged & wait
  local A Z B Gh Gw hr wr t dnsa dnsb g4 stray
  A=$(v6 home a) Z=$(v6 home z) B=$(v6 work b) Gh=$(v6 home g) Gw=$(v6 work g); dnsa=$(net4 a home).255.253 dnsb=$(net4 b work).255.253
  hr=$(json a home '$s->{mesh_range}') wr=$(json b work '$s->{mesh_range}'); stray=${hr%::/48}::99

  reach a "$Gh" "a reaches the gateway"; reach b "$Gw" "b reaches the gateway"; reach z "$A" "z reaches a"
  in_ a ip -6 route replace "$wr" dev home; apart a "$B" "no routes: a cannot reach b"; in_ a ip -6 route del "$wr" dev home
  # The admin of work alone names the stand-ins of home on g as a private network, and g as an exit.
  t=$(net4 g home).0.0/16; g4=$(v4 g home a)
  change work route g lan trick "$t"; change work route g exit; follow work b g
  shows g work 'join ", ", map { $_->{state} } @{$s->{routes}}' "not allowed, not allowed" "only work approved an lan route into home: the gateway does not allow it"
  in_ b ip route replace "$t" dev work
  apart b "$g4" "b cannot reach a with it"
  in_ b ip route del "$t" dev work; change work unroute g trick; change work unroute g exit; follow work b g
  change home route g mesh work "$wr"; follow home a g
  shows a home 'join " ", @{route("work")}{qw(kind range gateway state)}' "mesh $wr g used" "a has the route"
  apart a "$B" "approved only in home: a cannot reach b"
  in_ b ip -6 route replace "$hr" dev work; apart b "$A" "approved only in home: b cannot reach a"; in_ b ip -6 route del "$hr" dev work
  change work route g mesh home "$hr"; follow work b g
  reach a "$B" "approved in both: a reaches b"; reach b "$A" "approved in both: b reaches a"
  sees a "$B" "b $A" "b sees a's own address"; sees b "$A" "a $B" "a sees b's own address"
  answers a "$dnsa" b.work.mesh "$B" "a resolves b" AAAA; answers b "$dnsb" a.home.mesh "$A" "b resolves a" AAAA
  answers a "$dnsa" nobody.work.mesh NXDOMAIN "an unknown name in work does not exist" AAAA
  # The gateway's address in work is no path to the gateway: that would be a tunnel in the tunnel.
  shows a home 'peer("g")->{path}' "direct 172\.31\.$n0\.24:[0-9]+" "a's path to the gateway is outside the tunnel"

  # The route makes sure that the packets enter the tunnel device.
  in_ z ip -6 route replace "$wr" dev home
  reach z "$A" "z still reaches a"; apart z "$B" "z shares no segment with the gateway and cannot reach b"

  local forged real before
  counter b INPUT "$A" "$B"; counter b INPUT "$stray" "$B"; counter g FORWARD "$stray" "$B"
  in_ a ip -6 addr add "$stray/128" dev home nodad
  before=$(in_ a cat /sys/class/net/home/statistics/tx_packets)
  in_ a ping -n -c 5 -i 0.2 -W 0.5 -I "$stray" "$B" >/dev/null 2>&1 || true
  before=$(($(in_ a cat /sys/class/net/home/statistics/tx_packets) - before))
  in_ a ping -n -c 5 -i 0.2 -W 0.5 -I "$A" "$B" >/dev/null 2>&1 || true
  forged=$(($(counted b INPUT "$stray" "$B") + $(counted g FORWARD "$stray" "$B"))) real=$(counted b INPUT "$A" "$B")
  [ "$real" -ge 5 ] && [ "$before" -ge 5 ] && [ "$forged" = 0 ] && r=0 || r=1
  check $r "a forged source is refused ($before packets sent with it, $forged arrived; $real with a's own address)"
  in_ a ip -6 addr del "$stray/128" dev home

  change home unroute g work
  gone a "$B" "route removed in home: a loses b"; apart b "$A" "route removed in home: b loses a"
  reach a "$Gh" "a still reaches the gateway"
}

# The firewall rules and extra chains of g, and whether it forwards. Empty standard chains do not count.
firewall() { in_ g sh -c 'iptables-save 2>/dev/null | sed -E "/^(#|\*|COMMIT|:[A-Z]+ ACCEPT)/d; s/ \[[0-9]+:[0-9]+\]//"; echo "ip_forward $(cat /proc/sys/net/ipv4/ip_forward)"
  # The device and the rule for its own table (number 10000) come and go with mesh.
  grep -H . /proc/sys/net/ipv4/conf/*/forwarding | grep -v "/home/"; ip rule | grep -v "^10000:"'; }

rules() {
  local office=172.31.39 J1 J2 DB DB4 k
  subnet main $net; subnet office $office
  network home j1=ci j2=ci db=db laptop=all
  box server server home "" main=$net.10
  box printer plain "" "" office=$office.50 & box j1 device home "" main=$net.21 & box j2 device home "" main=$net.22 &
  box db device home "" "main=$net.23 office=$office.20" --privileged --sysctl net.ipv4.ip_forward=0 & box laptop device home "" main=$net.24 & wait
  J1=$(v6 home j1) J2=$(v6 home j2) DB=$(v6 home db)
  reach j1 $J2 "one open segment: a job reaches another"; reach laptop $J1 "and the laptop reaches it"; reach laptop $DB "the laptop reaches db"
  port j2 tcp $J1 9001 open "a job reaches a port of another"
  change home isolate ci on; follow home j1 j2 laptop
  # Checks in one pair of braces run at the same time. A failure there leaves a file for `finish`.
  { apart j1 $J2 "isolated: a job does not reach another" & apart laptop $J1 "nor does the laptop reach it" & port j2 tcp $J1 9001 none "nor its ports" & wait; }
  change home rule ci db tcp/9000,udp/9002; change home route db lan office $office.0/24; change home rule ci $office.50 tcp/9001; follow home j1 j2 db laptop
  in_ db /mesh allow /d/home $office.0/24 >/dev/null 2>&1 && k=0 || k=1; check $k "db's owner allows the office"
  sees j1 $DB "db $J1" "a rule: a job reaches the open port of db"
  DB4=$(v4 j1 home db); sees j1 $DB4 "db $(v4 db home j1)" "also at its stand-in"
  port j1 udp $DB 9002 open "and the open UDP port"; reach j1 $DB "and can ping it"; port j2 tcp $office.50 9001 open "a job reaches the open port behind db"
  {
    port j1 tcp $DB 9001 none "no other TCP port" & port j1 tcp $DB4 9001 none "nor at the stand-in" & port j1 udp $DB 9003 none "no other UDP port" & port j1 tcp $office.50 9000 none "no other port behind db" &
    port j1 tcp $office.20 9001 none "nor db by its office address" & port j1 udp $DB 9002 none "no UDP answer from another port" elsewhere &
    port laptop udp $DB 9002 open "which the laptop does get" elsewhere &
    port db tcp $J1 9001 none "db cannot connect to a job" & port db udp $J1 9002 none "nor send it UDP" & apart db $J1 "nor ping it" &
    port j2 tcp $J1 9001 none "jobs stay apart" & port laptop tcp $DB 9001 open "the laptop still reaches every port of db" & wait
  }
  shows j1 home 'peer("db")->{ports}' "tcp/9000,udp/9002,$office.50/32 tcp/9001" "status shows the open ports"
  shows laptop home 'peer("db")->{ports}' all "and all ports in a shared segment"
  shows j1 home 'join ",", map { $_->{name} } @{$s->{peers}}' db "a job sees db only"
  change home rule ci db none; follow home j1 db
  closed j1 $DB "the rule ended: the port is closed"; port j1 tcp $office.50 9001 open "the other rule still works"
  change home isolate ci off; follow home j1 j2; reach j1 $J2 "open again: a job reaches another"
}

lan() {
  local office=172.31.35 before during after range ip t A4
  subnet main $net; subnet office $office
  # a and g share segment web, a and z share segment db. c has its own network with the range of the office.
  network home a=web,db g=web z=db c=web
  box server server home "" main=$net.10
  box l plain "" "" office=$office.50 &
  box a device home "" main=$net.21 & box z device home "" main=$net.22 &
  box c device home "ip link add own type dummy; ip addr add $office.7/24 dev own; ip link set own up" main=$net.23 &
  # Privileged, because mesh itself must switch forwarding on and off again. One rule is the administrator's.
  box g device home "iptables -A FORWARD -s 192.0.2.1 -j DROP" "main=$net.24 office=$office.20" --privileged --sysctl net.ipv4.ip_forward=0 & wait

  reach a "$(v6 home g)" "a reaches the gateway"; reach z "$(v6 home a)" "z reaches a"; reach g $office.50 "the gateway reaches l"
  apart a $office.50 "no route: a cannot reach l"
  before=$(firewall); same "$(grep ip_forward <<<"$before")" "ip_forward 0" "no route: the gateway does not forward"
  change home route g lan office $office.0/24; follow home a c g
  shows g home 'route("office")->{state}' "not allowed" "route approved, but the gateway's owner has not agreed"
  apart a $office.50 "so a cannot reach l"; same "$(firewall)" "$before" "and the gateway does not forward"
  in_ g /mesh allow /d/home $office.0/24 >/dev/null 2>&1 && r=0 || r=1; check $r "the gateway's owner allows the range"
  reach a $office.50 "route approved and allowed: a reaches l"
  sees a $office.50 "l $office.20" "l sees the gateway's address"
  shows a home 'join " ", @{route("office")}{qw(kind range gateway state)}' "lan 172\.31\.35\.0/24 g used" "a has the route"
  during=$(firewall); [ "$during" != "$before" ] && [[ $during == *"ip_forward 0"* && $during == *"/forwarding:1"* && $during == *"192.0.2.1"* ]] && r=0 || r=1
  check $r "the gateway forwards and keeps the administrator's rule ($(($(wc -l <<<"$during") - $(wc -l <<<"$before"))) new lines)"

  in_ z ip route replace $office.0/24 dev home
  reach z "$(v6 home a)" "z still reaches a"; apart z $office.50 "z shares no segment with the gateway and cannot reach l"
  sees l $office.20 "g $office.50" "l reaches the gateway in the office"
  A4=$(v4 g home a); in_ l ip route replace "$A4/32" via $office.20
  apart l "$A4" "l cannot ping a"; closed l "$A4" "l cannot connect to a"

  range=$(json c home 'route("office")->{range}'); ip=${range%.*}.50
  [[ $range =~ ^[0-9.]+/24$ && $range != "$office.0/24" ]] && r=0 || r=1; check $r "c uses the office's range itself and gets a stand-in range ($range)"
  if [ $r = 0 ]; then reach c "$ip" "c reaches l in the stand-in range"; sees c "$ip" "l $office.20" "l sees the gateway's address for c"; fi
  same "$(in_ c ip -o route get $office.50 2>&1 | sed 's/ src.*//')" "$office.50 dev own" "c's own network keeps its route"
  same "$(in_ c ip -o route show $office.0/24 | wc -l | tr -d ' ')" 1 "c has one route for that range"
  reach c $office.7 "c still has its own address"

  # The oldest process called mesh is the program itself, the other one is its helper.
  in_ g sh -c 'kill -9 "$(pgrep -o -x mesh)"'; t=$(now); r=1
  for _ in $(seq 25); do after=$(firewall); [ "$after" = "$before" ] && { r=0; break; }; sleep 0.2; done
  check $r "gateway killed with -9: firewall, forwarding and rules as before after $(since "$t")s"
  [ $r = 0 ] || diff <(echo "$before") <(echo "$after") || true
  same "$(in_ g ip -o link show dev home 2>&1 | grep -c 'does not exist' || true)" 1 "gateway killed with -9: the tunnel device is gone"
  gone a $office.50 "gateway killed with -9: a loses l"
}

exit_() {
  local public=203.0.113 priv=172.31.37 before t X
  server=$public.10
  subnet main $net; subnet public $public --internal; subnet private $priv
  network home a x
  box server server home "" public=$public.10
  # The router hides the main network behind its public address, as at home.
  box router plain "" "iptables -t nat -A POSTROUTING -s $net.0/24 ! -d $net.0/24 -j MASQUERADE" "main=$net.5 public=$public.5" --sysctl net.ipv4.ip_forward=1
  box s plain "" "" public=$public.50 & box l plain "" "" private=$priv.50 &
  box x device home "" "main=$net.20 public=$public.20 private=$priv.20" --sysctl net.ipv4.ip_forward=1 &
  # The dummy device gives a an IPv6 default route, which an exit must not leave open.
  box a device home "ip route add default via $net.5; ip link add six type dummy; ip link set six up; ip -6 addr add 2001:db8:36::2/64 dev six nodad; ip -6 route add default dev six" \
    main=$net.21 --sysctl net.ipv4.conf.all.src_valid_mark=1 & wait
  counter router FORWARD $net.21 $public.50
  six() { in_ a ip -6 -o route get 2600::1 2>&1 | sed -n 's/.*No route to host.*/unreachable/p; s/.*Network is unreachable.*/unreachable/p; s/.* \(dev [a-z0-9]*\) .*/\1/p' | head -1 || true; }
  outside() { counted router FORWARD $net.21 $public.50; }   # packets from a to s past the exit

  X=$(v6 home x); reach a "$X" "a reaches x" 25
  sees a $public.50 "s $public.5" "no exit: s sees the router's address"
  before=$(outside); [ "$before" -gt 0 ] && r=0 || r=1; check $r "no exit: the router counts $before packets from a to s"
  same "$(six)" "dev six" "no exit: public IPv6 has a route"
  in_ a /mesh exit /d/home x >/dev/null 2>&1 && r=1 || r=0; check $r "x is refused as an exit before the admin approves it"
  change home route x exit; follow home a x
  shows x home '(grep { $_->{kind} eq "exit" } @{$s->{routes}})[0]{state}' "not allowed" "x approved, but its owner has not agreed"
  in_ x /mesh allow /d/home exit >/dev/null 2>&1 && r=0 || r=1; check $r "x's owner allows it"
  shows a home '(grep { $_->{kind} eq "exit" } @{$s->{routes}})[0]{state}' available "x approved as an exit"
  sees a $public.50 "s $public.5" "approved but not chosen: s still sees the router's address"
  in_ a /mesh exit /d/home nosuch >/dev/null 2>&1 && r=1 || r=0; check $r "an unknown exit is refused"

  in_ a /mesh exit /d/home x >/dev/null 2>&1 && r=0 || r=1; check $r "a chooses x"
  sees a $public.50 "s $public.20" "exit on: s sees x's address"
  before=$(outside); sees a $public.50 "s $public.20" "exit on: again"
  same "$(($(outside) - before))" 0 "exit on: packets from a to s past the exit"
  shows a home '$s->{exit} . " " . (grep { $_->{kind} eq "exit" } @{$s->{routes}})[0]{state}' "x used" "exit on: status json"
  same "$(six)" unreachable "exit on: public IPv6 is refused"; reach a "$X" "exit on: the mesh itself still works over IPv6"


  # The route makes sure that the packets enter the tunnel device.
  sees x $priv.50 "l $priv.20" "x reaches l in its private network"
  in_ a ip route replace $priv.0/24 dev home
  apart a $priv.50 "a cannot ping l through the exit"; closed a $priv.50 "a cannot connect to l through the exit"

  docker pause $p-x >/dev/null; before=$(outside); t=$(now)
  closed a $public.50 "x stopped: a cannot reach s"
  shows a home '(grep { $_->{kind} eq "exit" } @{$s->{routes}})[0]{state}' unreachable "x stopped: status json" 45
  shows a home '$s->{exit_blocked} ? "blocked" : "open"' blocked "x stopped: status json says that traffic is blocked"
  [[ $(status a home) == *[Bb]locked* ]] && r=0 || r=1; check $r "x stopped: mesh status says that traffic is blocked"
  closed a $public.50 "x stopped for $(since "$t")s: a still cannot reach s"
  same "$(($(outside) - before))" 0 "x stopped: packets from a to s past the exit"
  # a reaches the server only through its default route, so this fails when a's own transport goes through the exit.
  change home segments x main,extra; r=0; t=$(now); logged a "home: map version $version" 10 || r=1
  check $r "x stopped: a still talks to the mesh server and gets version $version after $(since "$t")s"
  shows a home '$s->{server_connected} ? "connected" : "not connected"' connected "x stopped: status json shows the server"
  docker unpause $p-x >/dev/null
  sees a $public.50 "s $public.20" "x returns: s sees x's address" 40

  docker restart -t 0 $p-a >/dev/null
  reach a "$X" "a restarted" 25; sees a $public.50 "s $public.20" "a restarted: the exit is still on" 25
  in_ a /mesh exit /d/home off >/dev/null 2>&1 && r=0 || r=1; check $r "a switches the exit off"
  sees a $public.50 "s $public.5" "exit off: s sees the router's address"
  same "$(six)" "dev six" "exit off: public IPv6 has a route again"
  shows a home '$s->{exit} // "no exit"' "no exit" "exit off: status json"
  reach a "$X" "exit off: a still reaches x"

  in_ a /mesh exit /d/home x >/dev/null 2>&1 && r=0 || r=1; check $r "a chooses x again"
  sees a $public.50 "s $public.20" "exit on: s sees x's address"; before=$(outside)
  # The oldest process called mesh is the program itself, the other one is its helper.
  in_ a sh -c 'kill -9 "$(pgrep -o -x mesh)"'; r=1
  for _ in $(seq 50); do in_ a pgrep -x mesh >/dev/null || { r=0; break; }; sleep 0.1; done; check $r "mesh on a is killed, and its helper ends"
  closed a $public.50 "mesh ended with the exit on: a cannot reach s"; same "$(six)" unreachable "and public IPv6 stays refused"
  same "$(($(outside) - before))" 0 "mesh ended: packets from a to s past the exit"
  in_ a /mesh exit /d/home off >/dev/null 2>&1 && r=0 || r=1; check $r "mesh exit off works without a running mesh"
  sees a $public.50 "s $public.5" "the block is lifted: s sees the router's address"; same "$(six)" "dev six" "and public IPv6 has a route again"
}

r=0
if [ "$part" = exit ]; then exit_; else "$part"; fi
[ ! -e "$work/failed" ] || failed=1
exit $failed
