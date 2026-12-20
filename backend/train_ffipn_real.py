import argparse
import json
import random
import shutil
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from module5.ffipn_model import FFIPN, INPUT_DIM, _MODEL_PATH  # noqa: E402

REC = ROOT / "data" / "ffipn_batch_records.jsonl"
W = np.array([0.18, 0.25, 0.13, 0.04, 0.08, 0.08, 0.08, 0.16], dtype=np.float32)
REPEATS = 5
SEEDS = 2


def load(labels_path):
    labels = json.loads(Path(labels_path).read_text(encoding="utf-8"))
    X, y, g = [], [], []
    for line in REC.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except Exception:
            continue
        lab = labels.get(r["scan_id"] + ":" + r["patch_id"])
        if lab not in (0, 1):
            continue
        if len(r["feature_vector"]) != INPUT_DIM:
            continue
        X.append(r["feature_vector"])
        y.append(int(lab))
        g.append(r["file"])
    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int64), g


def auc(y, s):
    pos = [v for v, t in zip(s, y) if t == 1]
    neg = [v for v, t in zip(s, y) if t == 0]
    if not pos or not neg:
        return float("nan")
    wins = 0.0
    for p in pos:
        for n in neg:
            wins += 1.0 if p > n else (0.5 if p == n else 0.0)
    return wins / (len(pos) * len(neg))


def prf(y, pred):
    y = np.asarray(y)
    pred = np.asarray(pred)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    acc = float((pred == y).mean())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return acc, p, r, f1


def best_threshold(s, y):
    best, bt = -1.0, 0.5
    for t in np.linspace(0.05, 0.95, 19):
        f1 = prf(y, (s >= t).astype(int))[3]
        if f1 > best:
            best, bt = f1, float(t)
    return bt


def make_folds(groups, k, seed):
    uniq = sorted(set(groups))
    random.Random(seed).shuffle(uniq)
    fold_of = {name: i % k for i, name in enumerate(uniq)}
    return np.array([fold_of[x] for x in groups])


def fit(Xtr, ytr, seed, mask, epochs=300):
    torch.manual_seed(seed)
    m = FFIPN(input_dim=INPUT_DIM)
    opt = torch.optim.Adam(m.parameters(), lr=0.01, weight_decay=1e-3)
    lossf = nn.BCELoss()
    X = torch.tensor(Xtr * mask, dtype=torch.float32)
    y = torch.tensor(ytr, dtype=torch.float32)
    for _ in range(epochs):
        m.train()
        opt.zero_grad()
        lossf(m(X), y).backward()
        opt.step()
    m.eval()
    return m


def predict(m, X, mask):
    with torch.no_grad():
        return m(torch.tensor(X * mask, dtype=torch.float32)).numpy()


def baseline_scores(X, safety):
    s = X[:, :8] @ W
    if safety:
        # same idea as service.py: a patch that introduced a NEW vulnerability type is capped low
        capped = (X[:, 7] == 0.0) & (X[:, 13] == 1.0)
        s = np.where(capped, np.minimum(s, 0.15), s)
    return s


def run_cv(X, y, groups, method, mask, rep, k):
    fold = make_folds(groups, k, 100 + rep)
    oof = np.zeros(len(y))
    pred = np.zeros(len(y), dtype=int)
    for f in range(k):
        te, tr = fold == f, fold != f
        if te.sum() == 0 or tr.sum() == 0:
            continue
        if method in ("baseline", "baseline_safety"):
            safety = method == "baseline_safety"
            th = best_threshold(baseline_scores(X[tr], safety), y[tr])
            s = baseline_scores(X[te], safety)
            oof[te] = s
            pred[te] = (s >= th).astype(int)
        else:
            if len(set(y[tr])) < 2:
                oof[te] = float(y[tr].mean())
                pred[te] = int(y[tr].mean() >= 0.5)
                continue
            ps = [predict(fit(X[tr], y[tr], rep * 10 + s, mask), X[te], mask) for s in range(SEEDS)]
            s = np.mean(ps, axis=0)
            oof[te] = s
            pred[te] = (s >= 0.5).astype(int)
    acc, p, r, f1 = prf(y, pred)
    return acc, p, r, f1, auc(y, oof)


def summarize(X, y, groups, method, mask, k):
    rows = [run_cv(X, y, groups, method, mask, rep, k) for rep in range(REPEATS)]
    a = np.array(rows)
    return a.mean(axis=0), a.std(axis=0)


def mask_without(idx):
    m = np.ones(INPUT_DIM, dtype=np.float32)
    m[list(idx)] = 0.0
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default=str(Path.home() / "Downloads" / "ffipn_labels.json"))
    ap.add_argument("--save", action="store_true", help="train on ALL labeled rows and overwrite the live checkpoint")
    a = ap.parse_args()

    X, y, groups = load(a.labels)
    n1, n0 = int(y.sum()), int((1 - y).sum())
    print(f"labeled patches: {len(y)}  (good={n1}, bad={n0})  files: {len(set(groups))}")
    if len(y) < 30 or min(n1, n0) < 8:
        print("TOO FEW labels or too unbalanced for a trustworthy result (need >=30 and >=8 of each). Keep labeling.")
        return
    k = min(5, len(set(groups)))
    full = np.ones(INPUT_DIM, dtype=np.float32)

    configs = [
        ("Weighted-average rule", "baseline", full),
        ("Weighted rule + safety cap", "baseline_safety", full),
        ("FFIPN (all 14 features)", "ffipn", full),
        ("FFIPN no availability flags (8-13)", "ffipn", mask_without(range(8, 14))),
        ("FFIPN no compile (0,8)", "ffipn", mask_without([0, 8])),
        ("FFIPN no KLEE (1,9)", "ffipn", mask_without([1, 9])),
        ("FFIPN no semantic (2,3,7,10,13)", "ffipn", mask_without([2, 3, 7, 10, 13])),
        ("FFIPN no dependency (4,11)", "ffipn", mask_without([4, 11])),
        ("FFIPN no fuzz (5,12)", "ffipn", mask_without([5, 12])),
        ("FFIPN no heuristic (6)", "ffipn", mask_without([6])),
    ]
    out = []
    print(f"\n{k}-fold CV split by FILE, {REPEATS} repeats (mean +- std)")
    print(f"{'model':<38} {'acc':>13} {'prec':>13} {'recall':>13} {'F1':>13} {'AUC':>13}")
    for name, method, mask in configs:
        mean, std = summarize(X, y, groups, method, mask, k)
        print(f"{name:<38} " + " ".join(f"{m:5.3f}+-{s:4.3f}" for m, s in zip(mean, std)))
        out.append({"model": name, "acc": mean[0], "precision": mean[1], "recall": mean[2], "f1": mean[3], "auc": mean[4],
                    "std": [float(s) for s in std]})
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "reports" / "ffipn_results.json").write_text(
        json.dumps({"n": int(len(y)), "good": n1, "bad": n0, "files": len(set(groups)), "results": out}, indent=1), encoding="utf-8")
    print("\nsaved reports\\ffipn_results.json")

    if a.save:
        if _MODEL_PATH.exists():
            shutil.copy(_MODEL_PATH, str(_MODEL_PATH) + ".bak_synthetic")
        m = fit(X, y, 42, full)
        torch.save(m.state_dict(), _MODEL_PATH)
        print(f"SAVED final FFIPN (trained on all {len(y)} labeled rows) to {_MODEL_PATH}")


main()