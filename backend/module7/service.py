"""
Module 7: Evaluation & Benchmarking - Service (SRS 1.7.7, FE-1 .. FE-5)
Computes evaluation results from the saved score files, FFIPN reports and
KLEE results. Read-only: it never modifies detection, patching or validation.
"""
import csv
import json
from collections import Counter
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
M7_DIR = BACKEND / "module7_evaluation"

# Threshold chosen on the validation set (module2/models/juliet_v1/fe2_results.json)
JULIET_THRESHOLD = 0.56

# Devign result of the frozen detector (teammate's evaluation, devign_eval.py)
DEVIGN = {
    "auc": 0.463,
    "f1": 0.498,
    "note": "Chance level; consistent with published cross-dataset results.",
}

SRS_MAPPING = [
    {"id": "FE-1", "title": "Standard Dataset Integration", "status": "Done",
     "evidence": "Juliet evaluated (AUC 0.892, F1 0.703 on the full held-out test split of 9642 functions). Devign evaluated twice: Juliet-trained model AUC 0.463 (chance level), GraphGPS trained on Devign AUC 0.621 (weak but above all baselines)."},
    {"id": "FE-2", "title": "Detection Performance Metrics", "status": "Done",
     "evidence": "Precision, recall, F1 computed live from val/test scores (see Detection tab)."},
    {"id": "FE-3", "title": "Exploitability Confirmation Metrics", "status": "Done (small sample)",
     "evidence": "KLEE on 18 findings from 6 scans: exploit confirmation rate and false-positive reduction (see Exploitability tab)."},
    {"id": "FE-4", "title": "Patch Correctness & Robustness Evaluation", "status": "Done (with limitations)",
     "evidence": "123 validated patches: compile rate, verdicts, regression check; FFIPN ablation; label spot-check 5 of 6 agree."},
    {"id": "FE-5", "title": "Comparative Analysis Framework", "status": "Done (indirect comparison)",
     "evidence": "Comparison with published detection and repair systems (see Benchmark tab)."},
]


def _scores(name):
    with open(BACKEND / name, encoding="utf-8") as f:
        rows = json.load(f)["rows"]
    return [int(r["y"]) for r in rows], [float(r["p"]) for r in rows]


def _roc(y, p):
    order = sorted(range(len(p)), key=lambda i: -p[i])
    pos = sum(y)
    neg = len(y) - pos
    tp = fp = 0
    fpr, tpr = [0.0], [0.0]
    for i in order:
        if y[i] == 1:
            tp += 1
        else:
            fp += 1
        fpr.append(fp / neg if neg else 0.0)
        tpr.append(tp / pos if pos else 0.0)
    auc = sum((fpr[k] - fpr[k - 1]) * (tpr[k] + tpr[k - 1]) / 2 for k in range(1, len(fpr)))
    return fpr, tpr, auc


def _metrics(y, p, t):
    tp = sum(1 for a, b in zip(y, p) if b >= t and a == 1)
    fp = sum(1 for a, b in zip(y, p) if b >= t and a == 0)
    fn = sum(1 for a, b in zip(y, p) if b < t and a == 1)
    tn = sum(1 for a, b in zip(y, p) if b < t and a == 0)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {
        "accuracy": round((tp + tn) / len(y), 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }


def juliet_metrics():
    yv, pv = _scores("val_scores.json")
    yt, pt = _scores("test_scores.json")
    fpr, tpr, auc_t = _roc(yt, pt)
    _, _, auc_v = _roc(yv, pv)
    out = _metrics(yt, pt, JULIET_THRESHOLD)
    step = max(1, len(fpr) // 80)
    roc = [{"fpr": round(fpr[i], 4), "tpr": round(tpr[i], 4)} for i in range(0, len(fpr), step)]
    roc.append({"fpr": round(fpr[-1], 4), "tpr": round(tpr[-1], 4)})
    out.update({
        "threshold": JULIET_THRESHOLD,
        "n_test": len(yt),
        "n_val": len(yv),
        "auc_test": round(auc_t, 4),
        "auc_val": round(auc_v, 4),
        "roc": roc,
    })
    return out


def ffipn_ablation():
    with open(BACKEND / "reports" / "ffipn_results.json", encoding="utf-8") as f:
        d = json.load(f)
    keys = ("model", "acc", "precision", "recall", "f1", "auc")
    return {
        "n": d["n"], "good": d["good"], "bad": d["bad"], "files": d["files"],
        "results": [{k: r[k] for k in keys} for r in d["results"]],
    }


def patch_stats():
    rows = []
    with open(BACKEND / "data" / "ffipn_batch_records.jsonl", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    n = len(rows)
    dims = {}
    for dim in ("syntax", "semantic", "dependency", "symbolic", "fuzz"):
        dims[dim] = dict(Counter(str((r.get("dimension_status") or {}).get(dim, "-"))[:60] for r in rows))
    compiled = sum(1 for r in rows if r.get("compiles_cleanly"))
    return {
        "records": n,
        "files": len(set(r.get("file") for r in rows)),
        "verdicts": dict(Counter(r.get("verdict") for r in rows)),
        "compile_rate": round(100.0 * compiled / n, 1) if n else None,
        "dimensions": dims,
    }


def klee_validation():
    path = M7_DIR / "results" / "fe3_klee_findings.csv"
    if not path.exists():
        return {"available": False}
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    n = len(rows)
    c = Counter(r["exploitability_status"] for r in rows)
    return {
        "available": True,
        "total": n,
        "scans": len(set(r["scan_id"] for r in rows)),
        "status": dict(c),
        "exploit_confirmation_rate": round(100.0 * c.get("Exploitable", 0) / n, 1) if n else None,
        "false_positive_reduction": round(100.0 * c.get("Non-Exploitable", 0) / n, 1) if n else None,
    }


def fe5_text():
    path = M7_DIR / "results" / "fe5_comparison.md"
    if not path.exists():
        return {"available": False}
    return {"available": True, "text": path.read_text(encoding="utf-8", errors="replace")}


def _safe(fn):
    try:
        return fn()
    except Exception as e:
        return {"error": str(e)}


def _juliet_full_test_base():
    path = BACKEND / "module2" / "models" / "juliet_v1" / "fe2_results.json"
    with open(path, encoding="utf-8") as f:
        r = json.load(f)
    t = r["test_metrics"]
    sp = r["split_summary"]["test"]
    return {
        "n": t["total_samples"],
        "vulnerable": sp["vulnerable"],
        "safe": sp["safe"],
        "threshold": JULIET_THRESHOLD,
        "precision": t["precision"],
        "recall": t["recall"],
        "f1": t["f1_score"],
        "accuracy": t["accuracy"],
        "confusion": {"tp": t["true_positives"], "fp": t["false_positives"], "fn": t["false_negatives"], "tn": t["true_negatives"]},
    }


def devign_trained():
    """GraphGPS trained on the Devign train split, evaluated on the held-out Devign test split."""
    path = BACKEND / "module2" / "models" / "devign_v1" / "devign_results.json"
    if not path.exists():
        return {"available": False}
    with open(path, encoding="utf-8") as f:
        r = json.load(f)
    m = r["metrics"]
    n = r["test_graphs"]
    pos = (r["test_vulnerable"] / n) if n else 0.0
    trivial_f1 = 2 * pos / (1 + pos) if n else 0.0
    b = r.get("baselines", {})
    lr = b.get("logistic_regression(mean node vector + size)", {})
    sz = b.get("size_only(log #nodes)", {})
    rg = b.get("random_guess", {})
    jp = r.get("previous_juliet_trained_model_on_devign", {})
    comparison = [
        {"name": "GraphGPS trained on Devign (X-VISER)", "f1": m["f1_score"], "auc": r["auc"], "highlight": True},
        {"name": "Predict every function vulnerable", "f1": round(trivial_f1, 4), "auc": None},
        {"name": "Logistic regression (mean node vector + size)", "f1": lr.get("f1_score"), "auc": lr.get("auc")},
        {"name": "Function size only", "f1": sz.get("f1_score"), "auc": sz.get("auc")},
        {"name": "Random guess", "f1": rg.get("f1_score"), "auc": None},
        {"name": "Juliet-trained model (n = %s)" % jp.get("n"), "f1": jp.get("f1"), "auc": jp.get("auc")},
    ]
    return {
        "available": True,
        "n_test": n,
        "n_vulnerable": r["test_vulnerable"],
        "threshold": r["threshold_from_validation"],
        "auc": r["auc"],
        "f1": m["f1_score"],
        "precision": m["precision"],
        "recall": m["recall"],
        "accuracy": m["accuracy"],
        "best_epoch": r.get("best_epoch"),
        "comparison": comparison,
        "note": ("AUC is the main metric. F1 is close to the trivial predict-everything-vulnerable F1 (%.3f) because "
                 "%.0f%% of the test functions are vulnerable. The model ranks functions better than every baseline "
                 "(weak but real signal), so it is combined with the rules only through a heuristic hybrid score."
                 % (trivial_f1, 100 * pos)),
    }


def summary():
    return {
        "juliet": _safe(juliet_metrics),
        "juliet_full": _safe(juliet_full_test),
        "devign": DEVIGN,
        "devign_trained": _safe(devign_trained),
        "ffipn_ablation": _safe(ffipn_ablation),
        "patch_stats": _safe(patch_stats),
        "klee": _safe(klee_validation),
        "fe5": _safe(fe5_text),
        "srs": SRS_MAPPING,
    }


def juliet_full_test():
    """Full held-out Juliet test split with AUC computed from test_scores_full.json."""
    out = _juliet_full_test_base()
    try:
        y, p = _scores("test_scores_full.json")
        fpr, tpr, auc = _roc(y, p)
        step = max(1, len(fpr) // 80)
        roc = [{"fpr": round(fpr[i], 4), "tpr": round(tpr[i], 4)} for i in range(0, len(fpr), step)]
        roc.append({"fpr": round(fpr[-1], 4), "tpr": round(tpr[-1], 4)})
        out["auc"] = round(auc, 4)
        out["auc_n"] = len(y)
        out["roc"] = roc
    except Exception as e:
        out["auc_error"] = str(e)
    return out
