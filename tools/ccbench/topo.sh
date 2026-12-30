#!/bin/bash
# 在 `unshare -rn` 里执行：本命名空间=路由器(瓶颈)，两个子命名空间=服务端、客户端。
# 环境变量 LOSS(两向随机丢包) TBF(瓶颈) JIT VER ARGS COMP(none|tcp|reno|self) EVENT；self=同版本的第二条连接同瓶颈下载
set -u
unshare -n sleep 600 & S=$!
unshare -n sleep 600 & C=$!
sleep 0.3
trap 'kill $S $C 2>/dev/null' EXIT
ip link set lo up
ip link add rs type veth peer name s0 netns $S
ip link add rc type veth peer name c0 netns $C
ip addr add 10.0.1.1/24 dev rs; ip addr add 10.0.2.1/24 dev rc
for d in rs rc; do ip link set $d gso_max_size 1500 gso_max_segs 1; ip link set $d up; done
echo 1 > /proc/sys/net/ipv4/ip_forward   # 仅本私有命名空间
ns() { nsenter -t $1 -n "${@:2}"; }
ns $S ip link set lo up; ns $S ip addr add 10.0.1.2/24 dev s0; ns $S ip link set s0 gso_max_size 1500 gso_max_segs 1; ns $S ip link set s0 up; ns $S ip route add default via 10.0.1.1
ns $C ip link set lo up; ns $C ip addr add 10.0.2.2/24 dev c0; ns $C ip link set c0 gso_max_size 1500 gso_max_segs 1; ns $C ip link set c0 up; ns $C ip route add default via 10.0.2.1
JITX=""; [ -n "$JIT" ] && JITX="$JIT rate 1000mbit"   # 带 rate 时 netem 保序，抖动不造成乱序
case "$JIT" in "~"*) JITX=${JIT#?} ;; esac              # ~前缀：不带 rate，下行抖动会造成乱序
DOWN="delay 100ms $JITX loss $LOSS limit 100000"
ns $S tc qdisc add dev s0 root netem $DOWN || exit 1
ns $C tc qdisc add dev c0 root netem delay 100ms loss $LOSS limit 100000 || exit 1
tc qdisc add dev rc root tbf $TBF || exit 1
export QUIC_GO_DISABLE_GSO=${NOGSO:-true}
ns $S ./bin-$VER -role server $ARGS > srv.$TAG 2>&1 & SRV=$!
# 对手流：$1=二进制，其余参数两端共用
rival() { ns $S ./$1 -role server -addr 10.0.1.2:5000 "${@:2}" >/dev/null 2>&1 & CS=$!; sleep 0.3
  ns $C ./$1 -role client -addr 10.0.1.2:5000 -probe=false "${@:2}" -d ${DUR}s > comp.$TAG 2>&1 & CC=$!; }
case "$COMP" in
  tcp)  rival bin-new -proto tcp ;;
  reno) rival bin-old -cc cubic ;;
  self) rival bin-$VER -probe=true ;; # 两条连接同样发小请求，速率口径才对等
esac
sleep 0.3
both() { ns $S tc qdisc change dev s0 root netem delay $1 $JITX loss $2 limit 100000; ns $C tc qdisc change dev c0 root netem delay $1 loss $2 limit 100000; }
case "$EVENT" in
  burst)    ( sleep 15; both 100ms 70%; sleep 3; both 100ms $LOSS ) & ;;
  periodic) ( sleep 15; while :; do both 100ms 60%; sleep 2; both 100ms $LOSS; sleep 23; done ) & EV=$! ;;
  spike)    ( sleep 12; while :; do both 400ms $LOSS; sleep 1.5; both 100ms $LOSS; sleep 10; done ) & EV=$! ;;
esac
ns $C ./bin-$VER -role client $ARGS -d ${DUR}s > cli.$TAG 2>&1
[ "$COMP" != none ] && wait $CC
for i in $(seq 40); do grep -q loss= srv.$TAG && break; sleep 0.25; done
kill ${EV:-} $SRV ${CS:-} 2>/dev/null
drop=$(tc -s qdisc show dev rc | grep -oE 'dropped [0-9]+' | awk '{print $2}')
pk=$(tc -s qdisc show dev rc | grep -oE '[0-9]+ pkt \(dropped' | awk '{print $1}')
comp=""; [ "$COMP" != none ] && comp="对手avg=$(grep -oE '^avg=[0-9]+' comp.$TAG | cut -d= -f2)"
echo "$TAG $(sed 's/series=.*//' cli.$TAG) $(grep -oE 'loss=[0-9.]+%' srv.$TAG) tbfdrop=$drop/$pk $comp"
