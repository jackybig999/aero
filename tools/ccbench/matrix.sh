# 由 run.sh 调用（工作目录是输出目录）。深/浅缓冲、丢包、抖动、突发、与 TCP/Reno 抢带宽。
# 场景: 名字|两向丢包|瓶颈|抖动|客户端与服务端附加参数|对手|事件|时长秒
D="rate 20mbit burst 32kb limit 500kb"; SH="rate 20mbit burst 16kb limit 32kb"; M="rate 100mbit burst 128kb limit 2500kb"
cat > scen.txt <<S
A-deep-clean|0%|$D|||none|no|60
B-deep-loss1|1%|$D|||none|no|60
C-deep-loss5|5%|$D|||none|no|60
D-deep-loss9|9%|$D|||none|no|60
E-shallow-clean|0%|$SH|||none|no|60
F-shallow-loss1|1%|$SH|||none|no|60
G-5m-loss5|5%|rate 5mbit burst 16kb limit 150kb|||none|no|60
H-20m-jit10|0%|$D|10ms||none|no|60
I-burst-recover|0%|$D|||none|burst|90
J-applimited-then-bulk|0%|rate 20mbit burst 32kb limit 150kb||-apprate 200 -probe=false|none|no|60
K-vs-tcp-clean|0%|$D|||tcp|no|90
L-vs-tcp-loss1|1%|$D|||tcp|no|90
M-vs-reno-quic|0%|$D|||reno|no|90
N-vs-tcp-shallow|0%|$SH|||tcp|no|90
O-periodic-burst-loss1|1%|$D|||none|periodic|120
P-rtt-spike-loss5|5%|$D|||none|spike|90
Q-100m-burst-loss1|1%|$M|||none|burst|90
R-100m-jit10|0%|$M|10ms||none|no|60
S-vs-tcp-burst|0%|$D|||tcp|burst|120
S
one() { IFS='|' read -r name loss tbf jit args comp ev dur <<<"$1"; LOSS=$loss TBF="$tbf" JIT="$jit" ARGS="$args" COMP=$comp EVENT=$ev DUR=$dur VER=$2 TAG=$name.$2.$3 unshare -rn "$TOPO" 2>&1 | grep -E "^$name|rror"; }
export -f one
for rep in $(seq ${REPS:-3}); do while IFS= read -r line; do for v in $VERS; do printf '%s\0%s\0%s\0' "$line" $v $rep; done; done < scen.txt; done | xargs -0 -n3 -P7 bash -c 'one "$@"' _
