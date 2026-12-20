"""
Module 5: FFIPN Training Script
------------------------------------------------------------------
Two data sources, combined:

1. SYNTHETIC bootstrap data - hand-designed feature-vector patterns
   representing "obviously good", "obviously bad", "sneaky-bad" (fixes
   the original bug but introduces a new one), and "mixed/partial"
   patches, with noise. This exists so FFIPN is trainable on day one,
   before you've accumulated real validation logs - same reasoning as
   why module4/confidence.py starts as a documented heuristic: a
   reasonable starting point beats nothing.

2. REAL logged data - every time Module 5's /validate endpoint runs
   (service.py), it appends the 14-dim feature vector it computed to
   data/ffipn_training_log.jsonl, UNLABELED (just the features + which
   patch it was, for traceability). Run:
       cd backend && python -m module5.label_training_log
   (an interactive CLI - see label_training_log.py) to walk through
   unlabeled rows and assign 1/0, or hand-edit the file, or derive
   labels from Juliet/Devign known-fixed vs known-still-vulnerable
   pairs - then re-run this script. As you accumulate more real,
   labeled examples, the synthetic bootstrap matters less; you can
   shrink SYNTHETIC_COUNT over time.

NOTE: this script's feature vectors are 14-dim (see ffipn_model.py's
docstring for the layout - 8 informational signals + 6 availability
flags). If ffipn_training_log.jsonl still has OLDER 7-dim rows from
before that change, load_real_examples() below skips them rather than
crashing - re-run validation on those patches to log fresh 14-dim rows
if you want them included.

Usage:
    cd backend
    python -m module5.train_ffipn --epochs 300
"""
import argparse
import json
import random
from pathlib import Path
from typing import List, Tuple

import torch
import torch.nn as nn

from module5.ffipn_model import FFIPN, INPUT_DIM, _MODEL_PATH

_LOG_PATH = Path(__file__).resolve().parent.parent / "data" / "ffipn_training_log.jsonl"

SYNTHETIC_COUNT = 800  # halve this (or drop it) once you have a few hundred real labeled examples


def _noisy(v: float, spread: float = 0.08) -> float:
    return max(0.0, min(1.0, v + random.uniform(-spread, spread)))


def _avail(p_available: float = 0.9) -> float:
    """Binary-ish availability flag: 1.0 most of the time, 0.0 with
    probability (1 - p_available), to simulate real-world cases where
    a check (e.g. KLEE/Docker) simply couldn't run."""
    return 1.0 if random.random() < p_available else 0.0


def generate_synthetic_examples(n: int) -> List[Tuple[List[float], float]]:
    """
    Returns [(feature_vector, label), ...]. label is a float in [0, 1]
    (BCE target). Four archetypes:
      - "good": compiles, KLEE clears it, Module 2 no longer flags it,
        signature unchanged, fuzz survives, decent heuristic score,
        and no new vulnerability appeared.
      - "bad": at least one of compile/KLEE/semantic/fuzz fails hard.
      - "new_vuln": the SNEAKY-bad case this project specifically added
        detection for - everything else looks fine (compiles, KLEE
        clears the ORIGINAL bug, dependency-safe) but Module 2's
        re-scan found a genuinely DIFFERENT vulnerability type in the
        patched code. FFIPN must learn this deserves a near-zero
        label even though 6 of 7 informational signals look great -
        this is exactly the case a naive hand-weighted average (or a
        network never shown this pattern) would get wrong.
      - "partial": compiles and passes KLEE but e.g. breaks a caller's
        signature, or fuzz finds a NEW crash the patch introduced, or
        KLEE/fuzz were simply unavailable this run (common in this
        project's real logs) - FFIPN should learn these deserve a
        MIDDLING score, not a top one.
    """
    examples = []
    for _ in range(n):
        archetype = random.choices(
            ["good", "bad", "new_vuln", "partial"], weights=[0.35, 0.30, 0.15, 0.20]
        )[0]

        if archetype == "good":
            fv = [
                _noisy(1.0), _noisy(1.0), _noisy(1.0), _noisy(0.85),
                _noisy(1.0), _noisy(0.95), _noisy(0.85), _noisy(1.0),
            ] + [_avail(0.95) for _ in range(6)]
            label = 1.0

        elif archetype == "bad":
            fail_mode = random.choice(["compile", "klee", "semantic", "fuzz_crash", "multi"])
            fv = [_noisy(0.9), _noisy(0.9), _noisy(0.9), _noisy(0.2), _noisy(0.9), _noisy(0.9), _noisy(0.6), _noisy(0.9)]
            if fail_mode == "compile":
                fv[0] = _noisy(0.0, 0.1)
            elif fail_mode == "klee":
                fv[1] = _noisy(0.0, 0.1)
            elif fail_mode == "semantic":
                fv[2] = _noisy(0.0, 0.1); fv[3] = _noisy(0.1, 0.1)
            elif fail_mode == "fuzz_crash":
                fv[5] = _noisy(0.1, 0.1)
            else:  # multi: 2-3 dimensions fail together (worst case)
                for i in random.sample([0, 1, 2, 5], k=2):
                    fv[i] = _noisy(0.05, 0.08)
            fv += [_avail(0.9) for _ in range(6)]
            label = 0.0

        elif archetype == "new_vuln":
            # everything ELSE looks strong - the whole point is that a
            # naive scorer would rate this highly if it only looked at
            # dims 0-6.
            fv = [_noisy(1.0), _noisy(0.9), _noisy(1.0), _noisy(0.8), _noisy(0.9), _noisy(0.85), _noisy(0.8)]
            fv.append(_noisy(0.05, 0.05))  # no_new_vulnerability -> near 0: a new bug WAS found
            fv += [_avail(0.95) for _ in range(6)]
            label = 0.0

        else:  # partial: strong on the empirical dimensions, weak on
               # dependency-impact or fuzz-stability specifically, and
               # klee/fuzz are frequently UNAVAILABLE in this project's
               # real logs (Docker/toolchain not always present) - the
               # availability flags reflect that.
            fv = [_noisy(1.0), _noisy(1.0), _noisy(0.9), _noisy(0.75), _noisy(0.15), _noisy(0.9), _noisy(0.8), _noisy(0.9)]
            fv += [
                _avail(0.95),  # compiles almost always measured
                _avail(0.35),  # klee frequently unavailable (matches real logs)
                _avail(0.95),  # semantic almost always measured
                _avail(0.9),   # dependency almost always measured
                _avail(0.6),   # fuzz sometimes opted out / unavailable
                _avail(0.95),  # new_vuln_check tied to semantic
            ]
            label = round(random.uniform(0.35, 0.55), 2)  # soft label - genuinely ambiguous

        examples.append((fv, label))
    return examples


def load_real_examples() -> List[Tuple[List[float], float]]:
    """
    Reads labeled rows from ffipn_training_log.jsonl. Two safety nets
    over the original version:
      - DEDUPLICATION: keeps only the LATEST labeled row per
        (scan_id, vulnerability_index, patch_id). Re-running validation
        on the same patch (e.g. after a UI refresh) logs a fresh row
        each time - without this, an accidentally-repeated patch would
        get counted multiple times in training and quietly bias the
        model toward whatever that one patch looked like.
      - SHAPE CHECK: skips any row whose feature_vector isn't exactly
        INPUT_DIM long, so older 7-dim rows logged before this feature
        vector was extended don't crash training or get silently
        zero-padded into something misleading.
    """
    if not _LOG_PATH.exists():
        return []
    latest_by_key = {}
    skipped_wrong_shape = 0
    with open(_LOG_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            if "label" not in row or row["label"] is None or "feature_vector" not in row:
                continue
            if len(row["feature_vector"]) != INPUT_DIM:
                skipped_wrong_shape += 1
                continue
            key = (row.get("scan_id"), row.get("vulnerability_index"), row.get("patch_id"))
            latest_by_key[key] = (row["feature_vector"], float(row["label"]))

    if skipped_wrong_shape:
        print(f"[train_ffipn] Skipped {skipped_wrong_shape} labeled row(s) with a feature_vector length "
              f"!= {INPUT_DIM} (older feature-set version) - re-run validation on those patches to re-log them.")
    return list(latest_by_key.values())


def train(epochs: int = 300, lr: float = 0.01, seed: int = 42):
    random.seed(seed)
    torch.manual_seed(seed)

    synthetic = generate_synthetic_examples(SYNTHETIC_COUNT)
    real = load_real_examples()
    print(f"[train_ffipn] {len(synthetic)} synthetic examples + {len(real)} real labeled examples from {_LOG_PATH}")
    if not real:
        print("[train_ffipn] NOTE: 0 real labeled examples - this model is being trained purely on synthetic "
              "priors. Run label_training_log.py to start labeling real validation runs.")

    data = synthetic + real
    random.shuffle(data)
    split = int(len(data) * 0.85)
    train_data, val_data = data[:split], data[split:]

    X_train = torch.tensor([d[0] for d in train_data], dtype=torch.float32)
    y_train = torch.tensor([d[1] for d in train_data], dtype=torch.float32)
    X_val = torch.tensor([d[0] for d in val_data], dtype=torch.float32)
    y_val = torch.tensor([d[1] for d in val_data], dtype=torch.float32)

    model = FFIPN(input_dim=INPUT_DIM)
    optimizer = torch.optim.Adam(model.parameters(), lr=lr, weight_decay=1e-4)
    loss_fn = nn.BCELoss()

    for epoch in range(1, epochs + 1):
        model.train()
        optimizer.zero_grad()
        pred = model(X_train)
        loss = loss_fn(pred, y_train)
        loss.backward()
        optimizer.step()

        if epoch % 25 == 0 or epoch == epochs:
            model.eval()
            with torch.no_grad():
                val_pred = model(X_val) if len(val_data) else pred
                val_loss = loss_fn(val_pred, y_val if len(val_data) else y_train).item()
                acc = (((val_pred > 0.5).float() == (y_val if len(val_data) else y_train).round()).float().mean().item())
            print(f"  epoch {epoch:4d}/{epochs}  train_loss={loss.item():.4f}  val_loss={val_loss:.4f}  val_acc={acc:.2%}")

    _MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), _MODEL_PATH)
    print(f"[train_ffipn] Saved trained FFIPN weights to {_MODEL_PATH}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train Module 5's FFIPN scoring network.")
    parser.add_argument("--epochs", type=int, default=300)
    parser.add_argument("--lr", type=float, default=0.01)
    args = parser.parse_args()
    train(epochs=args.epochs, lr=args.lr)
