"""eval_split.py - score random functions from the Juliet val or test split and save every probability."""
import argparse
import json
import os
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model_scorer import ModelScorer, MODEL_DIR

ap = argparse.ArgumentParser()
ap.add_argument("--jsonl", default=r"C:\Users\Amina\Desktop\xvisor1\juliet_labeled.jsonl")
ap.add_argument("--split", choices=["val", "test"], required=True)
ap.add_argument("--n", type=int, default=200)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--out", required=True)
a = ap.parse_args()

split = json.load(open(MODEL_DIR / "split.json"))
key = "test" if a.split == "test" else next((k for k in ("val", "validation", "valid") if k in split), None)
if key is None:
    print("split.json keys are:", list(split))
    sys.exit(1)
ids = random.Random(a.seed).sample(split[key], a.n)
with open(a.jsonl, encoding="utf-8") as f:
    lines = [l for l in f if l.strip()]

sc = ModelScorer(extra_clang_args=["-target", "x86_64-pc-linux-gnu"])
rows, fails, t0 = [], 0, time.time()


def save():
    json.dump({"split": a.split, "seed": a.seed, "n_requested": a.n, "failed": fails,
               "root_mode": os.environ.get("XVISER_ROOT_MODE", "path"),
               "rows": rows}, open(a.out, "w"))


for k, gid in enumerate(ids):
    rec = json.loads(lines[gid])
    try:
        r = sc.score_function(rec["code"], cpp="cpp" in rec.get("source_file", ""))
    except Exception as e:
        fails += 1
        print("FAIL", gid, str(e)[:100])
        continue
    rows.append({"id": gid, "y": 1 if rec["label"] == "vulnerable" else 0, "p": r["probability"]})
    if (k + 1) % 50 == 0:
        print(f"  {k + 1}/{a.n} done ({time.time() - t0:.0f}s)")
        save()
save()
print(f"DONE {len(rows)} scored, {fails} failed -> {a.out}")