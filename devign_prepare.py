"""devign_prepare.py - builds the Devign EXTERNAL TEST set (both labels, never used for training)."""
import argparse
import json
import random
from collections import Counter
from pathlib import Path

from datasets import load_dataset

ap = argparse.ArgumentParser()
ap.add_argument("--split", default="test")
ap.add_argument("--n", type=int, default=1500)
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--out", default="devign_test.jsonl")
args = ap.parse_args()

ds = load_dataset("google/code_x_glue_cc_defect_detection", split=args.split)
print("columns:", ds.column_names, "| rows in split:", len(ds))

rows = [(i, s["func"], int(bool(s["target"]))) for i, s in enumerate(ds)]
print("labels in split (1=vulnerable):", Counter(r[2] for r in rows))

vul = [r for r in rows if r[2] == 1]
saf = [r for r in rows if r[2] == 0]
k = min(args.n // 2, len(vul), len(saf))
rnd = random.Random(args.seed)
pick = rnd.sample(vul, k) + rnd.sample(saf, k)
rnd.shuffle(pick)

with open(args.out, "w", encoding="utf-8") as f:
    for i, code, y in pick:
        f.write(json.dumps({
            "source_file": f"devign_{args.split}_{i}",
            "function_name": f"devign_{args.split}_{i}",
            "label": "vulnerable" if y else "safe",
            "cwe": None,
            "vulnerability_type": None,
            "code": code,
        }) + "\n")

L = sorted(len(c) for _, c, _ in pick)
print(f"wrote {len(pick)} records ({k} vulnerable + {k} safe) to {Path(args.out).resolve()}")
print("code length chars min/median/max:", L[0], L[len(L) // 2], L[-1])