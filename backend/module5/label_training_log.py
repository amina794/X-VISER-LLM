"""
Module 5: interactive labeling helper for ffipn_training_log.jsonl
------------------------------------------------------------------
train_ffipn.py can only use REAL logged validation runs once they
have a label (1.0 = this was actually a good, safe patch; 0.0 = it
wasn't) - service.py logs every run UNLABELED. This script walks you
through the unlabeled rows one at a time and lets you assign a label
by eye (or by checking the actual scan/patch in the app), then writes
them back in place (with a .bak backup of the original file first).

Usage:
    cd backend
    python -m module5.label_training_log
"""
import json
from pathlib import Path

_LOG_PATH = Path(__file__).resolve().parent.parent / "data" / "ffipn_training_log.jsonl"

_FEATURE_NAMES_HINT = (
    "compiles, klee, semantic_fixed, semantic_conf_drop, dependency_safe, "
    "fuzz_stability, heuristic_confidence, no_new_vuln,\n"
    "               [availability flags: compiles, klee, semantic, dependency, fuzz, new_vuln_check]"
)


def load_rows():
    rows = []
    if not _LOG_PATH.exists():
        return rows
    with open(_LOG_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows


def save_rows(rows):
    if _LOG_PATH.exists():
        backup = _LOG_PATH.with_suffix(".jsonl.bak")
        backup.write_text(_LOG_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    with open(_LOG_PATH, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


def main():
    rows = load_rows()
    unlabeled = [r for r in rows if r.get("label") is None]
    if not unlabeled:
        print("No unlabeled rows - nothing to do.")
        return

    print(f"{len(unlabeled)} unlabeled row(s) out of {len(rows)} total.\n")
    print("For each row you'll see its scan/patch id and feature vector.")
    print(f"Feature order: {_FEATURE_NAMES_HINT}\n")
    print("Enter: 1 = this WAS a good/safe patch, 0 = it was NOT, s = skip, q = quit and save.\n")

    changed = 0
    for row in rows:
        if row.get("label") is not None:
            continue
        print("-" * 60)
        print(f"scan_id={row.get('scan_id')}  vuln_idx={row.get('vulnerability_index')}  "
              f"patch_id={row.get('patch_id')}")
        print(f"feature_vector = {row.get('feature_vector')}")
        print(f"FFIPN's own trust_score at the time = {row.get('trust_score')}  verdict = {row.get('verdict')}")
        ans = input("Label (1/0/s/q): ").strip().lower()
        if ans == "q":
            break
        if ans in ("", "s"):
            continue
        if ans not in ("0", "1"):
            print("  (not recognized - skipping this row)")
            continue
        row["label"] = float(ans)
        changed += 1

    if changed:
        save_rows(rows)
        print(f"\nSaved {changed} new label(s) to {_LOG_PATH}")
        print(f"(backup of the pre-edit file at {_LOG_PATH.with_suffix('.jsonl.bak')})")
        print("Run `python -m module5.train_ffipn` next to retrain with these included.")
    else:
        print("\nNo changes made.")


if __name__ == "__main__":
    main()
