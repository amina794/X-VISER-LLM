"""Held-out check of the backend pipeline: random functions from the Juliet TEST split
(split.json), scored by ModelScorer. F1 should be near the training result (0.70)."""
import argparse, json, random, sys, time
from pathlib import Path
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model_scorer import ModelScorer, MODEL_DIR

ap = argparse.ArgumentParser()
ap.add_argument("--jsonl", default=r"C:\Users\Amina\Downloads\X-VISER_Juliet_dataset_and_model\dataset\juliet_labeled.jsonl")
ap.add_argument("--n", type=int, default=200)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--target", choices=["none", "linux"], default="none")
a = ap.parse_args()

split = json.load(open(MODEL_DIR / "split.json"))
ids = random.Random(a.seed).sample(split["test"], a.n)
with open(a.jsonl, encoding="utf-8") as f:
    lines = [l for l in f if l.strip()]          # same indexing as training (blank lines skipped)

sc = ModelScorer(extra_clang_args=["-target", "x86_64-pc-linux-gnu"] if a.target == "linux" else [])
probs, ys, fails, t0 = [], [], 0, time.time()
for k, gid in enumerate(ids):
    rec = json.loads(lines[gid])
    try:
        r = sc.score_function(rec["code"], cpp="cpp" in rec.get("source_file", ""))
    except Exception as e:
        fails += 1
        print("FAIL", gid, str(e)[:100])
        continue
    probs.append(r["probability"]); ys.append(1 if rec["label"] == "vulnerable" else 0)
    if (k + 1) % 25 == 0:
        print(f"  {k + 1}/{a.n} done ({time.time() - t0:.0f}s)")

p, y = np.array(probs), np.array(ys)
pred = (p >= sc.threshold).astype(int)
tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
pr = tp / (tp + fp) if tp + fp else 0; rc = tp / (tp + fn) if tp + fn else 0
f1 = 2 * pr * rc / (pr + rc) if pr + rc else 0
print("\n===== RESULT (target=%s, n=%d scored, %d failed) =====" % (a.target, len(p), fails))
print("prob min %.3f  max %.3f  std %.3f  unique(3dp) %d" % (p.min(), p.max(), p.std(), len(set(p.round(3)))))
print("mean prob: vulnerable %.3f | safe %.3f" % (p[y == 1].mean() if (y == 1).any() else float('nan'),
                                                   p[y == 0].mean() if (y == 0).any() else float('nan')))
print("P %.3f  R %.3f  F1 %.3f   TP %d FP %d FN %d TN %d" % (pr, rc, f1, tp, fp, fn, tn))
print("sec/function: %.2f" % ((time.time() - t0) / max(len(ids), 1)))