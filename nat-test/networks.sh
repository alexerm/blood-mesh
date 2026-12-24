#!/usr/bin/env bash
# Tests names, several meshes on one machine, gateways and exits. Usage: networks.sh PART path/to/linux/mesh
#   names   the resolver of a mesh, `mesh status`
#   two     one device in two meshes, also when both use the same range
#   bridge  a gateway between two meshes, also when both use the same range
#   lan     a gateway to a private network
#   rules   single ports between devices of isolated segments, also behind a gateway
#   exit    internet traffic through another device; 203.0.113.0/24 plays the internet
# Set SPARSE=1 to run these tests with sparse network maps.
# Everything runs in local containers named bmt-net-PART-*, removed at the end. Parts can run at the same time.
# shellcheck disable=SC2015,SC2016  # `test && r=0 || r=1`, and Perl in single quotes
set -euo pipefail   # so no `cmd | grep -q`: it stops cmd early, which counts as a failure
part=${1:-} img=blood-mesh-build
case $part in names) n=30;; two) n=31;; bridge) n=32;; lan) n=34;; exit) n=36;; rules) n=38;; *) echo "usage: networks.sh names|two|bridge|lan|rules|exit MESH"; exit 2;; esac
bin=$(realpath "$2") p=bmt-net-$part net=172.31.$n server=172.31.$n.10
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
use IO::Socket::INET;
my $data = pack "N*", 0 .. 262143;
my $s = IO::Socket::INET->new(Listen => 16, LocalPort => 9000, ReuseAddr => 1) or die "port 9000: $!";
$SIG{CHLD} = "IGNORE";
while (1) {
  my $c = $s->accept or next;
  if (fork) { close $c; next }
  alarm 20; local $/;
  my $got = <$c>;
  print $c $got eq $data ? "$ENV{NAME} " . $c->peerhost . "\n$data" : "damaged\n";
  close $c; exit;
}
E
# tcp.pl IP: prints "NAME ADDRESS" from tcpd.pl, "none" without a connection, "stalled" or "damaged".
cat > "$work/t/tcp.pl" <<'E'
use IO::Socket::INET;
my $data = pack "N*", 0 .. 262143;
$SIG{PIPE} = "IGNORE"; $SIG{ALRM} = sub { print "stalled"; exit };
my $c = IO::Socket::INET->new(PeerAddr => $ARGV[0], PeerPort => 9000, Timeout => 3) or do { print "none"; exit };
alarm 15; print $c $data; $c->shutdown(1);
my $who = <$c>; local $/; my $back = <$c>;
chomp $who; print defined $back && $back eq $data ? $who : "damaged";
E
# Every container also answers on TCP port 9001 and on the UDP ports 9002 and 9003, from there or from a new port.
cat > "$work/t/portd.pl" <<'E'
use IO::Socket::INET;
if (!fork) { my $s = IO::Socket::INET->new(Listen => 16, LocalPort => 9001, ReuseAddr => 1) or die; while (1) { my $c = $s->accept or next; print $c "open\n"; close $c } }
for my $port (9002, 9003) {
  next if fork;
  my $s = IO::Socket::INET->new(LocalPort => $port, Proto => "udp") or die;
  my $other = IO::Socket::INET->new(Proto => "udp") or die;
  while (1) { my $from = $s->recv(my $m, 100) // next; $m eq "elsewhere" ? $other->send("open", 0, $from) : $s->send("open", 0, $from) }
}
sleep;
E
# port.pl tcp|udp IP PORT [TEXT]: prints "open" after an answer, else "none" within 2 s.
cat > "$work/t/port.pl" <<'E'
use IO::Socket::INET;
$SIG{ALRM} = sub { print "none"; exit }; alarm 2; $| = 1;
if ($ARGV[0] eq "udp") {
  # Not bound to one sender, so that an answer from another port counts too.
  my $c = IO::Socket::INET->new(Proto => "udp"); $c->send($ARGV[3] // "x", 0, pack_sockaddr_in($ARGV[2], inet_aton($ARGV[1])));
  $c->recv(my $m, 100); print $m || "none";
} else {
  my $c = IO::Socket::INET->new(PeerAddr => $ARGV[1], PeerPort => $ARGV[2]) or do { print "none"; exit };
  print <$c> ? "open" : "none";
}
E
# dns.pl SERVER NAME TYPE: prints the IPv4 address in the answer, else its code, or "none" after 2 s.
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
  # The next mesh must see this one's range.
  for _ in $(seq 100); do [ -n "$(ip -4 -o addr show dev "$name" 2>/dev/null)" ] && break; sleep 0.1; done
done
while :; do sleep 60; done
E

# --- networks and containers ---
declare -A port=()
subnet() { docker network create --label "$p" --subnet "$2.0/24" "${@:3}" "$p-$1" >/dev/null; }   # subnet NAME PREFIX OPTIONS...
mesh() { in_ admin /mesh "$@"; }
# network MESH NET DEVICE[=SEGMENTS]...: the server has the address NET.0.1, the devices follow in order.
network() {
  local m=$1 d; port[$m]=$((51820 + ${#port[@]})); mkdir -p "$work/$m"
  for d in server "${@:3}"; do d=${d%%=*}; mkdir "$work/$m/$d"; mesh keygen "/w/$m/$d" > "$work/$m/$d.card"; done
  mesh init "/w/$m/admin" "$m" "$(cat "$work/$m/server.card")" "$2.0.0" >/dev/null
  if [ "${SPARSE:-0}" = 1 ]; then mesh sparse "/w/$m/admin" >/dev/null; fi
  for d in "${@:3}"; do
    if [ "${d#*=}" = "$d" ]; then mesh add "/w/$m/admin" "$d" "$(cat "$work/$m/$d.card")" >/dev/null
    else mesh add "/w/$m/admin" "${d%%=*}" "$(cat "$work/$m/${d%%=*}.card")" "${d#*=}" >/dev/null; fi
  done
  for d in server "${@:3}"; do cp "$work/$m"/admin/{admin.pub,network.map} "$work/$m/${d%%=*}/"; done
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
  docker create --label "$p" --name "$p-$1" --hostname "$1" --cap-add NET_ADMIN --device /dev/net/tun --network "$p-${first%=*}" --ip "${first#*=}" \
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
answers() { local r=0 t got; t=$(now); got=$(until_is 10 "${4//./\\.}" resolve "$1" "$2" "$3" "${6:-A}") || r=1; check $r "$5 ($3 ${6:-A}: $got, $(since "$t")s)"; }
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
# shows FROM MESH EXPRESSION WANTED TEXT [SECONDS]
shows() { local r=0 t got; t=$(now); got=$(until_is "${6:-10}" "$4" json "$1" "$2" "$3") || r=1; check $r "$5 ('$got', $(since "$t")s)"; }
same() { local r; [ "$1" = "$2" ] && r=0 || r=1; check $r "$3 ('$1'$([ "$1" = "$2" ] || echo ", expected '$2'"))"; }   # same GOT WANTED TEXT
# counter FROM CHAIN SOURCE DESTINATION: starts to count packets. counted: how many so far.
counter() { in_ "$1" iptables -I "$2" -s "$3" -d "$4" -j ACCEPT; }
counted() { in_ "$1" iptables -nvxL "$2" | awk -v s="$3" -v d="$4" '$8 == s && $9 == d {n = $1} END {print n + 0}'; }

names() {
  subnet main $net
  network home 10.77 a=all b=web c=db
  box server server home "" main=$net.10
  box a device home "" main=$net.21; box b device home "" main=$net.22; box c device home "" main=$net.23
  local dns=10.77.255.253 mode text
  reach a 10.77.0.3 "a reaches b"; reach a 10.77.0.4 "a reaches c"
  answers a $dns b.home.mesh 10.77.0.3 "a resolves b"
  answers a $dns B.Home.MESH 10.77.0.3 "capital letters make no difference"
  answers a $dns a.home.mesh 10.77.0.2 "a resolves itself"
  answers a $dns server.home.mesh 10.77.0.1 "a resolves the server"
  reach a "$(resolve a $dns c.home.mesh)" "a pings the address that the name c gives"
  answers a $dns nobody.home.mesh NXDOMAIN "an unknown name does not exist"
  answers a $dns b.home.mesh NOERROR "b has no IPv6 address" AAAA
  answers a $dns example.com REFUSED "names outside the mesh are refused"
  answers b $dns a.home.mesh 10.77.0.2 "b resolves a"
  answers b $dns c.home.mesh NXDOMAIN "b shares no segment with c and cannot resolve it"

  mode=$(in_ a stat -c '%a %F' /d/home/control 2>&1 || true); same "$mode" "600 socket" "only the owner can open the control socket"
  text=$(status a home)
  [[ $text == *home* && $text == *10.77.0.2* && $text == *10.77.0.3* && $text == *web* ]] && r=0 || r=1; check $r "mesh status shows the network, a, b and its segment ('$(head -1 <<<"$text")')"
  shows a home 'join " ", @$s{qw(network name address range mesh_range)}, $s->{exit} // "no exit"' "home a 10\.77\.0\.2 10\.77\.0\.0/16 10\.77\.0\.0/16 no exit" "status json describes a"
  shows a home '$s->{server_connected} ? "connected" : "not connected"' connected "status json: server"
  shows a home 'join " ", sort map { "$_->{name}=$_->{address}" } @{$s->{peers}}' "b=10\.77\.0\.3 c=10\.77\.0\.4" "status json: the peers of a"
  shows b home 'join " ", sort map { $_->{name} } @{$s->{peers}}' a "status json: b knows only a"
  shows a home 'peer("b")->{segments}' web "status json: the segment of b"
  shows a home 'peer("b")->{path}' "direct 172\.31\.$n\.22:[0-9]+" "status json: the path to b"
  in_ a iptables -I OUTPUT -d $net.22 -j DROP; in_ b iptables -I OUTPUT -d $net.21 -j DROP
  shows a home 'peer("b")->{path}' relay "direct path blocked: status json shows the relay" 20
  reach a 10.77.0.3 "a reaches b through the relay"
  docker pause $p-c >/dev/null
  shows a home 'peer("c")->{path}' offline "c stopped: status json shows it as offline" 40
  docker unpause $p-c >/dev/null

  change home revoke b
  answers a $dns b.home.mesh NXDOMAIN "b revoked: its name disappears"
  shows a home 'peer("b")->{name}' missing "b revoked: status json does not list it"
  answers a $dns c.home.mesh 10.77.0.4 "c still has its name"
  in_ a /mesh status /d/nothing >/dev/null 2>&1 && r=1 || r=0; check $r "mesh status fails when no mesh runs for the folder"
}

two() {
  subnet main $net
  # h and l have the same address, in different meshes.
  network home 10.77 h d e; network work 10.88 w d; network lab 10.77 l e
  box server server "home work lab" "" main=$net.10
  box h device home "" main=$net.21 & box w device work "" main=$net.22 & box l device lab "" main=$net.23 & wait
  box d device "home work" "" main=$net.24 & box e device "home lab" "" main=$net.25 & wait
  reach d 10.77.0.2 "d reaches h in home"; reach d 10.88.0.2 "d reaches w in work at the same time"
  sees d 10.77.0.2 "h 10.77.0.3" "h sees d's address in home"; sees d 10.88.0.2 "w 10.88.0.3" "w sees d's address in work"
  sees h 10.77.0.3 "d 10.77.0.2" "h reaches d"; sees w 10.88.0.3 "d 10.88.0.2" "w reaches d"
  answers d 10.77.255.253 h.home.mesh 10.77.0.2 "d resolves h"; answers d 10.88.255.253 w.work.mesh 10.88.0.2 "d resolves w"
  if [ "${SPARSE:-0}" = 1 ]; then reach d 10.77.0.4 "d reaches e in home"; fi
  shows d home 'join " ", @$s{qw(network address)}, map { $_->{name} } grep { $_->{path} ne "offline" } @{$s->{peers}}' "home 10\.77\.0\.3 (h e|e h)" "status of home on d"
  shows d work 'join " ", @$s{qw(network address)}, map { $_->{name} } grep { $_->{path} ne "offline" } @{$s->{peers}}' "work 10\.88\.0\.3 w" "status of work on d"

  local range prefix ip text again
  shows e home '$s->{range}' "10\.77\.0\.0/16" "e: home came first and keeps its range"
  range=$(json e lab '$s->{range}'); prefix=${range%.0.0/16}
  [[ $range =~ ^[0-9]+\.[0-9]+\.0\.0/16$ && $range != 10.77.* ]] && r=0 || r=1; check $r "e: lab gets a stand-in range ($range)"
  if [ $r = 0 ]; then
    answers e "$prefix.255.253" l.lab.mesh "$prefix.0.2" "e resolves l to an address in the stand-in range"
    ip=$(resolve e "$prefix.255.253" l.lab.mesh)
    reach e "$ip" "e reaches l"; reach l 10.77.0.3 "l reaches e at its real address"
    sees e "$ip" "l 10.77.0.3" "l sees e's real address"; sees l 10.77.0.3 "e $ip" "e sees l in the stand-in range"
    sees e 10.77.0.2 "h 10.77.0.4" "the same host number in home is another machine"
    text=$(status e lab); [[ $text == *"$range"* && $text == *10.77.0.0/16* ]] && r=0 || r=1; check $r "mesh status names $range and 10.77.0.0/16"
    shows e lab '$s->{mesh_range}' "10\.77\.0\.0/16" "status json names the real range"
    docker restart -t 0 $p-e >/dev/null
    reach e "$ip" "e restarted: it reaches l at the same address" 25
    again=$(json e lab '$s->{range}'); same "$again" "$range" "e restarted: the same stand-in range"
    reach e 10.77.0.2 "e restarted: it reaches h in home"
  fi
}

bridge() {
  subnet main $net
  # a and g share segment web, a and z share segment db.
  network home 10.77 a=web,db g=web z=db; network work 10.88 b g
  network north 10.77 a2 g2; network south 10.77 b2 g2
  mesh alias /w/north/g2 10.98.0.0; mesh alias /w/south/g2 10.99.0.0
  local gateway=(--sysctl net.ipv4.ip_forward=1)
  box server server "home work north south" "" main=$net.10
  box a device home "" main=$net.21 & box z device home "" main=$net.22 & box b device work "" main=$net.23 &
  box g device "home work" "" main=$net.24 "${gateway[@]}" &
  box a2 device north "" main=$net.25 & box b2 device south "" main=$net.26 & box g2 device "north south" "" main=$net.27 "${gateway[@]}" & wait

  reach a 10.77.0.3 "a reaches the gateway"; reach b 10.88.0.3 "b reaches the gateway"; reach z 10.77.0.2 "z reaches a"
  apart a 10.88.0.2 "no routes: a cannot reach b"
  # The admin of work alone names the range of home as a private network, and g as an exit.
  change work route g lan trick 10.77.0.0/16; change work route g exit; follow work b g
  shows g work 'join ", ", map { $_->{state} } @{$s->{routes}}' "not allowed, not allowed" "only work approved an lan route into home: the gateway does not allow it"
  in_ b ip route replace 10.77.0.0/16 dev work
  apart b 10.77.0.2 "b cannot reach a with it"
  in_ b ip route del 10.77.0.0/16 dev work; change work unroute g trick; change work unroute g exit; follow work b g
  change home route g mesh work 10.88.0.0/16; follow home a g
  shows a home 'join " ", @{route("work")}{qw(kind range gateway state)}' "mesh 10\.88\.0\.0/16 g used" "a has the route"
  apart a 10.88.0.2 "approved only in home: a cannot reach b"; apart b 10.77.0.2 "approved only in home: b cannot reach a"
  change work route g mesh home 10.77.0.0/16; follow work b g
  reach a 10.88.0.2 "approved in both: a reaches b"; reach b 10.77.0.2 "approved in both: b reaches a"
  sees a 10.88.0.2 "b 10.77.0.2" "b sees a's own address"; sees b 10.77.0.2 "a 10.88.0.2" "a sees b's own address"
  answers a 10.77.255.253 b.work.mesh 10.88.0.2 "a resolves b"; answers b 10.88.255.253 a.home.mesh 10.77.0.2 "b resolves a"
  answers a 10.77.255.253 nobody.work.mesh NXDOMAIN "an unknown name in work does not exist"
  # The gateway's address in work is no path to the gateway: that would be a tunnel in the tunnel.
  shows a home 'peer("g")->{path}' "direct 172\.31\.$n\.24:[0-9]+" "a's path to the gateway is outside the tunnel"

  # The route makes sure that the packets enter the tunnel device.
  in_ z ip route replace 10.88.0.0/16 dev home
  reach z 10.77.0.2 "z still reaches a"; apart z 10.88.0.2 "z shares no segment with the gateway and cannot reach b"

  local forged real before
  counter b INPUT 10.77.0.2 10.88.0.2; counter b INPUT 10.77.0.99 10.88.0.2; counter g FORWARD 10.77.0.99 10.88.0.2
  in_ a ip addr add 10.77.0.99/32 dev home
  before=$(in_ a cat /sys/class/net/home/statistics/tx_packets)
  in_ a ping -n -c 5 -i 0.2 -W 0.5 -I 10.77.0.99 10.88.0.2 >/dev/null 2>&1 || true
  before=$(($(in_ a cat /sys/class/net/home/statistics/tx_packets) - before))
  in_ a ping -n -c 5 -i 0.2 -W 0.5 -I 10.77.0.2 10.88.0.2 >/dev/null 2>&1 || true
  forged=$(($(counted b INPUT 10.77.0.99 10.88.0.2) + $(counted g FORWARD 10.77.0.99 10.88.0.2))) real=$(counted b INPUT 10.77.0.2 10.88.0.2)
  [ "$real" -ge 5 ] && [ "$before" -ge 5 ] && [ "$forged" = 0 ] && r=0 || r=1
  check $r "a forged source is refused ($before packets sent with it, $forged arrived; $real with a's own address)"
  in_ a ip addr del 10.77.0.99/32 dev home

  change home unroute g work
  gone a 10.88.0.2 "route removed in home: a loses b"; apart b 10.77.0.2 "route removed in home: b loses a"
  reach a 10.77.0.3 "a still reaches the gateway"

  # Both meshes use 10.77.0.0/16. The gateway knows them as 10.98.0.0/16 and 10.99.0.0/16.
  reach a2 10.77.0.3 "same range: a2 reaches the gateway"; reach b2 10.77.0.3 "same range: b2 reaches the gateway"
  shows g2 north '$s->{range}' "10\.98\.0\.0/16" "same range: the gateway uses its alias for north"
  shows g2 south '$s->{range}' "10\.99\.0\.0/16" "same range: the gateway uses its alias for south"
  apart a2 10.99.0.2 "same range, no routes: a2 cannot reach b2"
  change north route g2 mesh south 10.99.0.0/16; follow north a2 g2
  change south route g2 mesh north 10.98.0.0/16; follow south b2 g2
  answers a2 10.77.255.253 b2.south.mesh 10.99.0.2 "same range: a2 resolves b2"
  answers b2 10.77.255.253 a2.north.mesh 10.98.0.2 "same range: b2 resolves a2"
  reach a2 10.99.0.2 "same range: a2 reaches b2"; reach b2 10.98.0.2 "same range: b2 reaches a2"
  sees a2 10.99.0.2 "b2 10.98.0.2" "same range: b2 sees a2 in the range of north"; sees b2 10.98.0.2 "a2 10.99.0.2" "same range: a2 sees b2 in the range of south"
}

# The firewall rules and extra chains of g, and whether it forwards. Empty standard chains do not count.
firewall() { in_ g sh -c 'iptables-save 2>/dev/null | sed -E "/^(#|\*|COMMIT|:[A-Z]+ ACCEPT)/d; s/ \[[0-9]+:[0-9]+\]//"; echo "ip_forward $(cat /proc/sys/net/ipv4/ip_forward)"
  # The device and the rule for its own table (number 10000) come and go with mesh.
  grep -H . /proc/sys/net/ipv4/conf/*/forwarding | grep -v "/home/"; ip rule | grep -v "^10000:"'; }

rules() {
  local office=172.31.39 J1=10.77.0.2 J2=10.77.0.3 DB=10.77.0.4 k
  subnet main $net; subnet office $office
  network home 10.77 j1=ci j2=ci db=db laptop=all
  box server server home "" main=$net.10
  box printer plain "" "" office=$office.50 & box j1 device home "" main=$net.21 & box j2 device home "" main=$net.22 &
  box db device home "" "main=$net.23 office=$office.20" --privileged --sysctl net.ipv4.ip_forward=0 & box laptop device home "" main=$net.24 & wait
  reach j1 $J2 "one open segment: a job reaches another"; reach laptop $J1 "and the laptop reaches it"; reach laptop $DB "the laptop reaches db"
  port j2 tcp $J1 9001 open "a job reaches a port of another"
  change home isolate ci on; follow home j1 j2 laptop
  # Checks in one pair of braces run at the same time. A failure there leaves a file for `finish`.
  { apart j1 $J2 "isolated: a job does not reach another" & apart laptop $J1 "nor does the laptop reach it" & port j2 tcp $J1 9001 none "nor its ports" & wait; }
  change home rule ci db tcp/9000,udp/9002; change home route db lan office $office.0/24; change home rule ci $office.50 tcp/9001; follow home j1 j2 db laptop
  in_ db /mesh allow /d/home $office.0/24 >/dev/null 2>&1 && k=0 || k=1; check $k "db's owner allows the office"
  sees j1 $DB "db $J1" "a rule: a job reaches the open port of db"
  port j1 udp $DB 9002 open "and the open UDP port"; reach j1 $DB "and can ping it"; port j2 tcp $office.50 9001 open "a job reaches the open port behind db"
  {
    port j1 tcp $DB 9001 none "no other TCP port" & port j1 udp $DB 9003 none "no other UDP port" & port j1 tcp $office.50 9000 none "no other port behind db" &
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
  local office=172.31.35 before during after range ip t
  subnet main $net; subnet office $office
  # a and g share segment web, a and z share segment db. c has its own network with the range of the office.
  network home 10.77 a=web,db g=web z=db c=web
  box server server home "" main=$net.10
  box l plain "" "" office=$office.50 &
  box a device home "" main=$net.21 & box z device home "" main=$net.22 &
  box c device home "ip link add own type dummy; ip addr add $office.7/24 dev own; ip link set own up" main=$net.23 &
  # Privileged, because mesh itself must switch forwarding on and off again. One rule is the administrator's.
  box g device home "iptables -A FORWARD -s 192.0.2.1 -j DROP" "main=$net.24 office=$office.20" --privileged --sysctl net.ipv4.ip_forward=0 & wait

  reach a 10.77.0.3 "a reaches the gateway"; reach z 10.77.0.2 "z reaches a"; reach g $office.50 "the gateway reaches l"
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
  reach z 10.77.0.2 "z still reaches a"; apart z $office.50 "z shares no segment with the gateway and cannot reach l"
  sees l $office.20 "g $office.50" "l reaches the gateway in the office"
  in_ l ip route replace 10.77.0.0/16 via $office.20
  apart l 10.77.0.2 "l cannot ping a"; closed l 10.77.0.2 "l cannot connect to a"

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
  local public=203.0.113 priv=172.31.37 before t
  server=$public.10
  subnet main $net; subnet public $public --internal; subnet private $priv
  network home 10.77 a x
  box server server home "" public=$public.10
  # The router hides the main network behind its public address, as at home.
  box router plain "" "iptables -t nat -A POSTROUTING -s $net.0/24 ! -d $net.0/24 -j MASQUERADE" "main=$net.5 public=$public.5" --sysctl net.ipv4.ip_forward=1
  box s plain "" "" public=$public.50 & box l plain "" "" private=$priv.50 &
  box x device home "" "main=$net.20 public=$public.20 private=$priv.20" --sysctl net.ipv4.ip_forward=1 &
  # The dummy device gives a an IPv6 default route, which an exit must not leave open.
  box a device home "ip route add default via $net.5; ip link add six type dummy; ip link set six up; ip -6 addr add 2001:db8:36::2/64 dev six nodad; ip -6 route add default dev six" \
    main=$net.21 --sysctl net.ipv4.conf.all.src_valid_mark=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 & wait
  counter router FORWARD $net.21 $public.50
  six() { in_ a ip -6 -o route get 2600::1 2>&1 | sed -n 's/.*No route to host.*/unreachable/p; s/.*Network is unreachable.*/unreachable/p; s/.* \(dev [a-z0-9]*\) .*/\1/p' | head -1 || true; }
  outside() { counted router FORWARD $net.21 $public.50; }   # packets from a to s past the exit

  reach a 10.77.0.3 "a reaches x" 25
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
  same "$(six)" unreachable "exit on: public IPv6 is refused"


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
  reach a 10.77.0.3 "a restarted" 25; sees a $public.50 "s $public.20" "a restarted: the exit is still on" 25
  in_ a /mesh exit /d/home off >/dev/null 2>&1 && r=0 || r=1; check $r "a switches the exit off"
  sees a $public.50 "s $public.5" "exit off: s sees the router's address"
  same "$(six)" "dev six" "exit off: public IPv6 has a route again"
  shows a home '$s->{exit} // "no exit"' "no exit" "exit off: status json"
  reach a 10.77.0.3 "exit off: a still reaches x"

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
