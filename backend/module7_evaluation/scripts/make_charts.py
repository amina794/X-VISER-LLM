import json, csv
import numpy as np
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

B = Path(r"D:\X-VISER_project\xvisor1\backend")
OUT = Path(r"D:\X-VISER_project\charts")
OUT.mkdir(exist_ok=True)

def load(name):
    rows = json.load(open(B / name))["rows"]
    return np.array([r["y"] for r in rows]), np.array([r["p"] for r in rows])

yv, pv = load("val_scores.json")
yt, pt = load("test_scores.json")

def roc(y, p):
    o = np.argsort(-p)
    y = y[o]
    tps = np.cumsum(y)
    fps = np.cumsum(1 - y)
    tpr = np.r_[0, tps / tps[-1]]
    fpr = np.r_[0, fps / fps[-1]]
    auc = float(np.sum((fpr[1:] - fpr[:-1]) * (tpr[1:] + tpr[:-1]) / 2))
    return fpr, tpr, auc

def metrics(y, p, t):
    pred = (p >= t).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return dict(acc=(tp + tn) / len(y), precision=prec, recall=rec, f1=f1, tp=tp, fp=fp, fn=fn, tn=tn)

# threshold chosen on validation set only, then applied to test
best_t, best_f1 = 0.5, -1
for t in np.unique(pv):
    f = metrics(yv, pv, t)["f1"]
    if f > best_f1:
        best_f1, best_t = f, float(t)

best_t = 0.56  # official val-tuned threshold from fe2_results.json
fpr, tpr, auc_t = roc(yt, pt)
_, _, auc_v = roc(yv, pv)
m = metrics(yt, pt, best_t)
print("threshold (from val):", round(best_t, 4))
print("val AUC:", round(auc_v, 3), " test AUC:", round(auc_t, 3))
print("test metrics:", {k: round(v, 3) if isinstance(v, float) else v for k, v in m.items()})

with open(OUT / "juliet_metrics.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["metric", "value"])
    for k in ("acc", "precision", "recall", "f1"):
        w.writerow([k, round(m[k], 4)])
    w.writerow(["auc", round(auc_t, 4)])
    w.writerow(["threshold_from_val", round(best_t, 4)])
    w.writerow(["n_test", len(yt)])

# 1 ROC curve
plt.figure(figsize=(5, 4.5))
plt.plot(fpr, tpr, color="#1f77b4", lw=2, label="GraphGPS (test) AUC=%.3f" % auc_t)
plt.plot([0, 1], [0, 1], "--", color="gray", label="chance")
plt.xlabel("False positive rate"); plt.ylabel("True positive rate")
plt.title("Juliet test ROC (n=%d)" % len(yt)); plt.legend(loc="lower right"); plt.tight_layout()
plt.savefig(OUT / "1_juliet_roc.png", dpi=200); plt.close()

# 2 metrics bar
names = ["Accuracy", "Precision", "Recall", "F1"]
vals = [m["acc"], m["precision"], m["recall"], m["f1"]]
plt.figure(figsize=(5.5, 4))
bars = plt.bar(names, vals, color="#1f77b4")
for b, v in zip(bars, vals):
    plt.text(b.get_x() + b.get_width() / 2, v + 0.01, "%.3f" % v, ha="center")
plt.ylim(0, 1.05); plt.title("Juliet test metrics (threshold from val)"); plt.tight_layout()
plt.savefig(OUT / "2_juliet_metrics.png", dpi=200); plt.close()

# 3 FFIPN ablation
res = json.load(open(B / "reports" / "ffipn_results.json"))
rows = res["results"]
with open(OUT / "ffipn_ablation.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["model", "acc", "precision", "recall", "f1", "auc"])
    for r in rows:
        w.writerow([r["model"]] + [round(r[k], 4) for k in ("acc", "precision", "recall", "f1", "auc")])
labels = [r["model"] for r in rows][::-1]
auc_v2 = [r["auc"] for r in rows][::-1]
plt.figure(figsize=(8, 0.5 * len(rows) + 1.5))
plt.barh(labels, auc_v2, color="#2a9d8f")
for i, v in enumerate(auc_v2):
    plt.text(v + 0.005, i, "%.3f" % v, va="center", fontsize=8)
plt.xlim(0.5, 0.9); plt.xlabel("AUC")
plt.title("FFIPN ablation (grouped 5-fold CV x5, n=%d)" % res["n"]); plt.tight_layout()
plt.savefig(OUT / "3_ffipn_ablation_auc.png", dpi=200); plt.close()

# 4 Juliet vs Devign (Devign numbers taken from the saved Devign evaluation)
plt.figure(figsize=(5.5, 4))
x = np.arange(2)
plt.bar(x - 0.18, [auc_t, 0.463], 0.36, label="AUC", color="#1f77b4")
plt.bar(x + 0.18, [m["f1"], 0.498], 0.36, label="F1", color="#e9c46a")
plt.xticks(x, ["Juliet (test)", "Devign (real-world)"])
plt.ylim(0, 1.05); plt.legend(); plt.title("Synthetic vs real-world generalization"); plt.tight_layout()
plt.savefig(OUT / "4_juliet_vs_devign.png", dpi=200); plt.close()

print("saved to", OUT)

