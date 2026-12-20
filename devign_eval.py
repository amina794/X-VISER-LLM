"""devign_eval.py - external test: Juliet-trained model on real-world Devign functions."""
import argparse
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "backend" / "module2"))
try:
    import clang
    for _f in (Path(clang.__file__).resolve().parent / "native").glob("libclang.*"):
        os.environ.setdefault("CLANG_LIBRARY_FILE", str(_f))
        break
except Exception:
    pass

import model_scorer as ms


def auc(y, p):
    pos = [q for q, l in zip(p, y) if l == 1]
    neg = [q for q, l in zip(p, y) if l == 0]
    if not pos or not neg:
        return float("nan")
    w = 0.0
    for a in pos:
        for b in neg:
            w += 1.0 if a > b else (0.5 if a == b else 0.0)
    return w / (len(pos) * len(neg))


ap = argparse.ArgumentParser()
ap.add_argument("--jsonl", default=str(ROOT / "devign_test.jsonl"))
ap.add_argument("--n", type=int, default=200)
ap.add_argument("--out", default=str(ROOT / "devign_results.jsonl"))
args = ap.parse_args()

recs = [json.loads(l) for l in open(args.jsonl, encoding="utf-8") if l.strip()][: args.n]
scorer = ms.ModelScorer(extra_clang_args=["-target", "x86_64-pc-linux-gnu"])
thr = scorer.threshold

rows, fails = [], Counter()
fail_by_label = Counter()
t0 = time.time()
for k, r in enumerate(recs, 1):
    y = 1 if r["label"] == "vulnerable" else 0
    try:
        res = scorer.score_function(r["code"])
        rows.append({"id": r["source_file"], "y": y, "p": res["probability"], "nodes": res["num_nodes"]})
    except Exception as e:
        stage = str(e).split(":")[0] if isinstance(e, ms.ScoringError) else "other"
        fails[stage] += 1
        fail_by_label[(stage, r["label"])] += 1
        rows.append({"id": r["source_file"], "y": y, "p": None, "stage": stage})
    if k % 25 == 0:
        print(f"  {k}/{len(recs)} done ({time.time() - t0:.0f}s)")

with open(args.out, "w", encoding="utf-8") as f:
    for x in rows:
        f.write(json.dumps(x) + "\n")

ok = [x for x in rows if x["p"] is not None]
y = [x["y"] for x in ok]
p = [x["p"] for x in ok]
tp = sum(1 for a, b in zip(y, p) if a == 1 and b >= thr)
fp = sum(1 for a, b in zip(y, p) if a == 0 and b >= thr)
fn = sum(1 for a, b in zip(y, p) if a == 1 and b < thr)
tn = sum(1 for a, b in zip(y, p) if a == 0 and b < thr)
prec = tp / (tp + fp) if tp + fp else 0.0
rec = tp / (tp + fn) if tp + fn else 0.0
f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
mv = [b for a, b in zip(y, p) if a == 1]
ms_ = [b for a, b in zip(y, p) if a == 0]

print(f"\n===== DEVIGN RESULT (n requested {len(recs)}, scored {len(ok)}, failed {len(recs) - len(ok)}) =====")
print("failures by stage:", dict(fails))
print("failures by (stage, label):", dict(fail_by_label))
print(f"threshold {thr}")
print(f"P {prec:.3f}  R {rec:.3f}  F1 {f1:.3f}  AUC {auc(y, p):.3f}   TP {tp} FP {fp} FN {fn} TN {tn}")
if mv and ms_:
    print(f"mean prob: vulnerable {sum(mv) / len(mv):.3f} | safe {sum(ms_) / len(ms_):.3f}")
print("prob min/max:", f"{min(p):.3f}/{max(p):.3f}" if p else "n/a")
print("Juliet official test (n=9642) for reference: P 0.570  R 0.915  F1 0.703")
print(f"results saved to {args.out}")