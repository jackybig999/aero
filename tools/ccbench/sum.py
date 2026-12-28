# 汇总 run.sh 的结果：每个场景、每个版本一行，取各次重复的中位数（速率附最小-最大）。
import collections, re, statistics, sys

rows = collections.defaultdict(list)
bad = 0
for line in open(sys.argv[1]):
    m = re.match(r'(\S+)\.(old|new)\.\d+ avg=(\d+) p50=(-?\d+) p95=(-?\d+)(?: p99=(-?\d+))? n=\d+.*?(?:loss=([\d.]+)%)?\s+tbfdrop=\d*/\d*\s*(?:对手avg=(\d+))?', line)
    if not m:
        print("BAD", line.strip())
        bad = 1
        continue
    name, ver, avg, p50, p95, p99, loss, comp = m.groups()
    rows[name, ver].append((int(avg), int(p50), int(p95), float(loss) if loss else None, int(comp or 0), int(p99 or -1)))

print("场景 版本 | 速率KB/s 中位(最小-最大) | 小请求p50/p95/p99 ms | 丢包% | 对手KB/s")
for (name, ver), r in sorted(rows.items()):
    cols = list(zip(*r))
    avg, p50, p95, comp, p99 = (statistics.median(cols[i]) for i in (0, 1, 2, 4, 5))
    seen = [x for x in cols[3] if x is not None]  # 服务端没来得及打印时缺失，不能当 0
    loss = f"{statistics.median(seen):.1f}" if seen else "-"
    print(f"{name} {ver} | {avg:.0f} ({min(x[0] for x in r)}-{max(x[0] for x in r)}) | {p50:.0f}/{p95:.0f}/{p99:.0f} | {loss} | {comp:.0f}")
sys.exit(bad or not rows)
