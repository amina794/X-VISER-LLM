"""threshold_report.py <val.json> <test.json> - pick the threshold on VAL, report it on TEST."""
import json
import sys

import numpy as np

val = json.load(open(sys.argv[1]))["rows"]
test = json.load(open(sys.argv[2]))["rows"]
arr = lambda rows: (np.array([r["p"] for r in rows]), np.array([r["y"] for r in rows]))
pv, yv = arr(val)
pt, yt = arr(test)


def metrics(p, y, t):
    pred = p >= t
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    pr = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * pr * rc / (pr + rc) if pr + rc else 0.0
    return pr, rc, f1, tp, fp, fn, tn


def auc(p, y):
    pos, neg = p[y == 1], p[y == 0]
    return float(((pos[:, None] > neg[None, :]).mean() + 0.5 * (pos[:, None] == neg[None, :]).mean()))


ths = np.round(np.arange(0.30, 0.96, 0.01), 2)
f1s = np.array([metrics(pv, yv, t)[2] for t in ths])
smooth = np.array([f1s[max(0, i - 3): i + 4].mean() for i in range(len(ths))])   # +-0.03 window
best = float(ths[int(smooth.argmax())])

print(f"VAL n={len(pv)} (vulnerable {int(yv.sum())}, safe {int((yv == 0).sum())}) | TEST n={len(pt)} "
      f"(vulnerable {int(yt.sum())}, safe {int((yt == 0).sum())})")
print(f"AUC  val {auc(pv, yv):.3f} | test {auc(pt, yt):.3f}\n")
print("thr   VAL P     R     F1  |  TEST P     R     F1")
for t in np.round(np.arange(0.30, 0.96, 0.05), 2):
    a, b = metrics(pv, yv, t), metrics(pt, yt, t)
    print(f"{t:.2f}      {a[0]:.3f} {a[1]:.3f} {a[2]:.3f} |       {b[0]:.3f} {b[1]:.3f} {b[2]:.3f}")
for name, t in (("current 0.56", 0.56), (f"chosen on VAL {best:.2f}", best)):
    a, b = metrics(pv, yv, t), metrics(pt, yt, t)
    print(f"\n{name}:  VAL P {a[0]:.3f} R {a[1]:.3f} F1 {a[2]:.3f}")
    print(f"{' ' * len(name)}   TEST P {b[0]:.3f} R {b[1]:.3f} F1 {b[2]:.3f}   TP {b[3]} FP {b[4]} FN {b[5]} TN {b[6]}")