# 由 run.sh 调用。高带宽场景（100~1000 Mbit/s，往返 200ms）；CPU 重，只并行 2 路。
one() { IFS='|' read -r name loss tbf ev v rep <<<"$1"; LOSS=$loss TBF="$tbf" JIT= ARGS="-probe=false" COMP=none EVENT=$ev DUR=30 VER=$v TAG=$name.$v.$rep unshare -rn "$TOPO" 2>&1 | grep -E "^$name|rror"; }
export -f one
for rep in $(seq ${REPS:-3}); do for v in $VERS; do
  echo "H100-loss1|1%|rate 100mbit burst 128kb limit 2500kb|no|$v|$rep"
  echo "H100-burst|1%|rate 100mbit burst 128kb limit 2500kb|burst|$v|$rep"
  echo "H300-loss05|0.5%|rate 300mbit burst 512kb limit 7500kb|no|$v|$rep"
  echo "H1000-clean|0%|rate 1000mbit burst 1mb limit 25mb|no|$v|$rep"
  echo "H1000-loss01|0.1%|rate 1000mbit burst 1mb limit 12mb|no|$v|$rep"
done; done | tr '\n' '\0' | xargs -0 -n1 -P2 bash -c 'one "$0"'
