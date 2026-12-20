"""heatmap_faithfulness.py - does masking the heatmap's top lines hurt the model more than masking random lines?"""
import argparse
import json
import os
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "backend" / "module2"))
try:
    import clang
    for _f in (Path(clang.__file__).resolve().parent / "native").glob("libclang.*"):
        os.environ.setdefault("CLANG_LIBRARY_FILE", str(_f))
        break
except Exception:
    pass

import model_scorer as ms
from module2.detector import detector      # only its rule-based generate_heatmap() is used

ap = argparse.ArgumentParser()
ap.add_argument("--jsonl", default=str(ROOT / "juliet_labeled.jsonl"))
ap.add_argument("--n", type=int, default=40)
ap.add_argument("--seed", type=int, default=42)
args = ap.parse_args()

scorer = ms.ModelScorer(extra_clang_args=["-target", "x86_64-pc-linux-gnu"])
thr = scorer.threshold


def score(code):
    try:
        return scorer.score_function(code)["probability"]
    except Exception:
        return None


def mask(code, idxs):
    lines = code.split("\n")
    for i in idxs:
        lines[i] = "/* masked */"
    return "\n".join(lines)


rnd = random.Random(args.seed)
vul = [json.loads(l) for l in open(args.jsonl, encoding="utf-8") if l.strip()]
vul = [r for r in vul if r["label"] == "vulnerable"]
rnd.shuffle(vul)

used = []
for r in vul:
    if len(used) >= args.n:
        break
    code = r["code"]
    p0 = score(code)
    if p0 is None or p0 < thr:
        continue
    hm = detector.generate_heatmap(code)
    cand = sorted([h for h in hm if h["importance"] > 0], key=lambda h: -h["importance"])
    if len(cand) < 3:
        continue
    top = [h["line"] - 1 for h in cand[:3]]
    others = [i for i, l in enumerate(code.split("\n")) if l.strip() and i not in top]
    if len(others) < 3:
        continue
    p_top = score(mask(code, top))
    p_rnd = [score(mask(code, rnd.sample(others, 3))) for _ in range(3)]
    p_rnd = [x for x in p_rnd if x is not None]
    if p_top is None or not p_rnd:
        continue
    used.append((p0, p_top, sum(p_rnd) / len(p_rnd)))
    print(f"  {len(used)}/{args.n}  original {p0:.3f} | top-3 masked {p_top:.3f} | random-3 masked {used[-1][2]:.3f}")

n = len(used)
if n == 0:
    print("no usable functions")
    sys.exit(0)
mean = lambda xs: sum(xs) / len(xs)
orig = mean([u[0] for u in used])
top_p = mean([u[1] for u in used])
rnd_p = mean([u[2] for u in used])
wins = sum(1 for u in used if (u[0] - u[1]) > (u[0] - u[2]))
flip_top = sum(1 for u in used if u[1] < thr)
flip_rnd = sum(1 for u in used if u[2] < thr)

print(f"\n===== HEATMAP FAITHFULNESS (n={n} vulnerable functions the model flagged) =====")
print(f"mean score  original {orig:.3f} | top-3 lines masked {top_p:.3f} | random 3 lines masked {rnd_p:.3f}")
print(f"mean drop   top-3 {orig - top_p:.3f}  vs  random {orig - rnd_p:.3f}")
print(f"top-3 masking hurt more than random in {wins}/{n} functions")
print(f"score fell below threshold {thr}: top-3 {flip_top}/{n}  vs  random {flip_rnd}/{n}")