#!/usr/bin/env bash
# 拥塞控制回测：三个网络命名空间模拟瓶颈链路，只在 `unshare -rn` 里改网络，不碰宿主。
# 用法: bash tools/ccbench/run.sh matrix|hbw [对比基准的 git 版本]
#   不给基准：只测当前工作区；给基准（提交号或本地有的标签，如 8217b01）：当前(new) 对 基准(old) 做 A/B。
#   REPS 每个场景重复次数（默认 3）；结果写 tmp/ccbench-run/<集合>.txt，末尾打印汇总。
set -euo pipefail
set_name=${1:-}; base=${2:-}
case $set_name in matrix | hbw) ;; *) sed -n '2,5p' "$0"; exit 2 ;; esac
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
out=$root/tmp/ccbench-run
mkdir -p "$out"
(cd "$here" && go build -o "$out/bin-new" .)
if [ -n "$base" ]; then
  rm -rf "$out/base" && mkdir -p "$out/base"
  git -C "$root" archive "$base" third_party/quic-go | tar -x -C "$out/base"
  sed "s|=> ../../third_party/quic-go|=> $out/base/third_party/quic-go|" "$here/go.mod" > "$out/base.mod"
  cp "$here/go.sum" "$out/base.sum"
  (cd "$here" && go build -modfile="$out/base.mod" -o "$out/bin-old" .)
  export VERS="old new"
else
  cp "$out/bin-new" "$out/bin-old" # 对手流场景用得到
  export VERS=new
fi
export TOPO=$here/topo.sh
cd "$out"
rm -f cli.* srv.* comp.*
bash "$here/$set_name.sh" > "$set_name.txt"
python3 -I "$here/sum.py" "$set_name.txt"
