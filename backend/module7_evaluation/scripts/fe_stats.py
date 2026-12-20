import json, csv
from collections import Counter
from pathlib import Path

P = Path(r"D:\X-VISER_project\xvisor1\backend\data\ffipn_batch_records.jsonl")
rows = [json.loads(l) for l in open(P, encoding="utf-8") if l.strip()]
n = len(rows)
fv = [r["feature_vector"] for r in rows]

def rate(num, den):
    return round(100.0 * num / den, 1) if den else None

verd = Counter(r["verdict"] for r in rows)
compiled = sum(1 for r in rows if r.get("compiles_cleanly"))
klee_av = [f for f in fv if f[9] >= 0.5]
klee_ok = [f for f in klee_av if f[1] >= 0.5]
sem_av = [f for f in fv if f[10] >= 0.5]
sem_fixed = [f for f in sem_av if f[2] >= 0.5]
nv_av = [f for f in fv if f[13] >= 0.5]
new_vuln = [f for f in nv_av if f[7] < 0.5]
fuzz_av = [f for f in fv if f[12] >= 0.5]
fuzz_stable = [f for f in fuzz_av if f[5] >= 0.99]

stats = [
    ("records", n),
    ("distinct source files", len(set(r["file"] for r in rows))),
    ("verdict Trustworthy", verd.get("Trustworthy", 0)),
    ("verdict Needs Review", verd.get("Needs Review", 0)),
    ("verdict Reject", verd.get("Reject", 0)),
    ("patch success rate % (Trustworthy / all)", rate(verd.get("Trustworthy", 0), n)),
    ("compile rate % (compiles cleanly)", rate(compiled, n)),
    ("KLEE measured on patch (count)", len(klee_av)),
    ("KLEE pass rate % (of measured)", rate(len(klee_ok), len(klee_av))),
    ("original vuln no longer flagged % (of measured)", rate(len(sem_fixed), len(sem_av))),
    ("new vulnerability introduced (count)", len(new_vuln)),
    ("regression prevention % (patches w/o new vuln)", rate(len(nv_av) - len(new_vuln), len(nv_av))),
    ("fuzz measured (count)", len(fuzz_av)),
    ("fuzz fully stable % (of measured)", rate(len(fuzz_stable), len(fuzz_av))),
]
out = Path(r"D:\X-VISER_project\charts\fe3_fe4_stats.csv")
with open(out, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["metric", "value"])
    w.writerows(stats)
for k, v in stats:
    print(k, "=>", v)
print("saved", out)
