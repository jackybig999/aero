# 由 run.sh 调用（工作目录是输出目录）。深/浅缓冲、丢包、抖动、乱序、突发、与 TCP/Reno/另一条同版本连接抢带宽、UDP 数据报。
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
J2-finewrite-then-bulk|0%|rate 20mbit burst 32kb limit 150kb||-apprate 1000 -chunk 600 -probe=false|none|no|60
B2-deep-stall|1%|$D||-stall 3ms|none|no|60
E2-shallow-stall|0%|$SH||-stall 3ms|none|no|60
Q2-100m-stall|1%|$M||-stall 3ms|none|no|60
K-vs-tcp-clean|0%|$D|||tcp|no|90
L-vs-tcp-loss1|1%|$D|||tcp|no|90
M-vs-reno-quic|0%|$D|||reno|no|90
N-vs-tcp-shallow|0%|$SH|||tcp|no|90
O-periodic-burst-loss1|1%|$D|||none|periodic|120
P-rtt-spike-loss5|5%|$D|||none|spike|90
Q-100m-burst-loss1|1%|$M|||none|burst|90
R-100m-jit10|0%|$M|10ms||none|no|60
H2-20m-reorder|0%|$D|~5ms||none|no|60
C2-reorder-loss5|5%|$D|~5ms||none|no|60
R2-100m-reorder-loss1|1%|$M|~2ms||none|no|60
S-vs-tcp-burst|0%|$D|||tcp|burst|120
T-dgram-deep-loss5|5%|$D||-proto dgram|none|no|60
U-dgram-shallow-loss1|1%|$SH||-proto dgram|none|no|60
V-dgram-burst-loss1|1%|$D||-proto dgram|none|burst|90
W-dgram-game-loss5|5%|$D||-proto dgram -bulk=false|none|no|60
X-two-flows-loss1|1%|$D|||self|no|90
Y-two-flows-shallow|0%|$SH|||self|no|90
S
[ -n "${ONLY:-}" ] && { grep -E "^($ONLY)" scen.txt > scen.only; mv scen.only scen.txt; }
[ -s scen.txt ] || { echo "ONLY=${ONLY:-} 没有匹配的场景" >&2; exit 2; }
one() { IFS='|' read -r name loss tbf jit args comp ev dur <<<"$1"; LOSS=$loss TBF="$tbf" JIT="$jit" ARGS="$args" COMP=$comp EVENT=$ev DUR=$dur VER=$2 TAG=$name.$2.$3 unshare -rn "$TOPO" 2>&1 | grep -E "^$name|rror"; }
export -f one
# 基准版早于数据报场景时只跑当前版：旧程序会把未知的 -proto 当成流下载，结果没有意义
dgram_old=yes; ./bin-old -h 2>&1 | grep -q dgram || dgram_old=no
for rep in $(seq ${REPS:-3}); do while IFS= read -r line; do for v in $VERS; do [[ $v = old && $dgram_old = no && $line == *dgram* ]] && continue; printf '%s\0%s\0%s\0' "$line" $v $rep; done; done < scen.txt; done | xargs -0 -n3 -P7 bash -c 'one "$@"' _
