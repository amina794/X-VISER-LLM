"""
Module 5: FFIPN Training Script
------------------------------------------------------------------
Two data sources, combined:

1. SYNTHETIC bootstrap data - hand-designed feature-vector patterns
   representing "obviously good", "obviously bad", and "mixed/partial"
   patches, with noise. This exists so FFIPN is trainable on day one,
   before you've accumulated real validation logs - same reasoning as
   why module4/confidence.py starts as a documented heuristic: a
   reasonable starting point beats nothing.

2. REAL logged data - every time Module 5's /validate endpoint runs
   (service.py), it appends the feature vector it computed to
   data/ffipn_training_log.jsonl, UNLABELED (just the features + which
   patch it was, for traceability). Run `label_training_log.py`
   (below) or manually edit that file to add "label": 1 or 0 based on
   whether YOU (or your validation-set ground truth from Juliet/Devign
   known-fixed vs known-still-vulnerable pairs) judge the patch as
   actually good - then re-run this script. As you accumulate more
   real, labeled examples, the synthetic bootstrap matters less; you
   can shrink SYNTHETIC_COUNT over time.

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


def generate_synthetic_examples(n: int) -> List[Tuple[List[float], float]]:
    """
    Returns [(feature_vector, label), ...]. label is a float in {0.0, 1.0}
    (BCE target). Three archetypes, evenly mixed:
      - "good": compiles, KLEE clears it, Module 2 no longer flags it,
        signature unchanged, fuzz survives, decent heuristic score.
      - "bad": at least one of compile/KLEE/semantic fails hard.
      - "partial": compiles and passes KLEE but e.g. breaks a caller's
        signature, or fuzz finds a NEW crash the patch introduced -
        FFIPN should learn these deserve a MIDDLING score, not a top
        one, which a simple hand-weighted average tends to get wrong.
    """
    examples = []
    for _ in range(n):
        archetype = random.choices(["good", "bad", "partial"], weights=[0.4, 0.35, 0.25])[0]

        if archetype == "good":
            fv = [
                _noisy(1.0), _noisy(1.0), _noisy(1.0), _noisy(0.85),
                _noisy(1.0), _noisy(0.95), _noisy(0.85),
            ]
            label = 1.0

        elif archetype == "bad":
            # pick which dimension(s) fail - a patch can fail compile
            # OR fail KLEE OR still be semantically vulnerable; any one
            # of these alone should be enough to drag the label to 0.
            fail_mode = random.choice(["compile", "klee", "semantic", "fuzz_crash", "multi"])
            fv = [_noisy(0.9), _noisy(0.9), _noisy(0.9), _noisy(0.2), _noisy(0.9), _noisy(0.9), _noisy(0.6)]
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
            label = 0.0

        else:  # partial: strong on the empirical dimensions, weak on
               # dependency-impact or fuzz-stability specifically -
               # this is the case a hand-weighted average tends to
               # over- or under-score, so it's the most valuable
               # archetype for FFIPN to actually learn from.
            fv = [_noisy(1.0), _noisy(1.0), _noisy(0.9), _noisy(0.75), _noisy(0.15), _noisy(0.9), _noisy(0.8)]
            label = round(random.uniform(0.35, 0.55), 2)  # soft label - genuinely ambiguous

        examples.append((fv, label))
    return examples


def load_real_examples() -> List[Tuple[List[float], float]]:
    if not _LOG_PATH.exists():
        return []
    examples = []
    with open(_LOG_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                if "label" in row and row["label"] is not None and "feature_vector" in row:
                    examples.append((row["feature_vector"], float(row["label"])))
            except Exception:
                continue
    return examples


def train(epochs: int = 300, lr: float = 0.01, seed: int = 42):
    random.seed(seed)
    torch.manual_seed(seed)

    synthetic = generate_synthetic_examples(SYNTHETIC_COUNT)
    real = load_real_examples()
    print(f"[train_ffipn] {len(synthetic)} synthetic examples + {len(real)} real labeled examples from {_LOG_PATH}")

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
