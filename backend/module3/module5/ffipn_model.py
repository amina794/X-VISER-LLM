"""
Module 5: Hybrid Patch Validation - FFIPN Model
Feed-Forward Information-Passing Network: a small MLP that learns how
to WEIGH the 5 validation dimensions together, instead of hardcoding
weights by hand (which is what module4/confidence.py's heuristic
scorer does - useful, but the weights there are engineering judgment,
not learned). FFIPN takes over the "combine everything into one
number" job with a trained, documented model.

Input feature vector (7 floats, each already normalized to [0, 1] by
service.py before this model ever sees them):
  0: compiles           (1.0 clean / 0.5 unavailable / 0.0 failed)
  1: klee_dynamic        (1.0 non-exploitable / 0.5 unavailable-no-evidence / 0.0 still exploitable)
  2: semantic_fixed       (1.0 Module 2 no longer flags it / 0.5 unavailable / 0.0 still flagged)
  3: semantic_conf_drop     (0-1, how much Module 2's confidence dropped for this vuln type)
  4: dependency_safe         (1.0 no risk / 0.5 low risk / 0.0 high risk - breaks callers)
  5: fuzz_stability           (0-1, fraction of randomized calls survived without crashing)
  6: heuristic_confidence      (Module 4's existing confidence.py score / 100)

Output: sigmoid -> trust_score in [0, 1] (service.py scales to 0-100).
"""
import torch
import torch.nn as nn
from pathlib import Path
from typing import List, Optional

FEATURE_NAMES = [
    "compiles", "klee_dynamic", "semantic_fixed", "semantic_conf_drop",
    "dependency_safe", "fuzz_stability", "heuristic_confidence",
]
INPUT_DIM = len(FEATURE_NAMES)

_MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "models" / "ffipn_model.pth"


class FFIPN(nn.Module):
    """Small feed-forward net: 7 -> 16 -> 8 -> 1, sigmoid output.
    Deliberately tiny - this is a WEIGHTING problem over 7 already-
    meaningful signals, not raw perception, so a large network would
    just overfit on a small labeled patch dataset."""

    def __init__(self, input_dim: int = INPUT_DIM):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 16),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(16, 8),
            nn.ReLU(),
            nn.Linear(8, 1),
        )

    def forward(self, x):
        return torch.sigmoid(self.net(x)).squeeze(-1)


class FFIPNScorer:
    """Singleton-style wrapper: loads trained weights if present,
    otherwise falls back to a hand-set reasonable-default weighting
    (documented, not random) so the endpoint still works before you've
    run train_ffipn.py for the first time."""

    def __init__(self):
        self.model = FFIPN()
        self.trained = False
        if _MODEL_PATH.exists():
            try:
                self.model.load_state_dict(torch.load(_MODEL_PATH, map_location="cpu"))
                self.trained = True
                print(f"[Module5/FFIPN] Loaded trained weights from {_MODEL_PATH}")
            except Exception as e:
                print(f"[Module5/FFIPN] Found {_MODEL_PATH} but couldn't load it ({e}) - using default weights.")
        else:
            print(f"[Module5/FFIPN] No trained weights at {_MODEL_PATH} yet - using untrained fallback "
                  f"(run train_ffipn.py to train a real model). Falling back to a fixed reasonable weighting.")
        self.model.eval()

    def score(self, feature_vector: List[float]) -> float:
        """Returns trust_score in [0, 1]."""
        if not self.trained:
            return self._fallback_weighting(feature_vector)
        with torch.no_grad():
            x = torch.tensor([feature_vector], dtype=torch.float32)
            return float(self.model(x).item())

    @staticmethod
    def _fallback_weighting(fv: List[float]) -> float:
        """
        Hand-set weights used ONLY until train_ffipn.py has produced
        real weights. Mirrors the FFIPN spec's intent (compile +
        symbolic-execution evidence weighted highest, since they're the
        strongest empirical signals; heuristic/semantic/dependency/fuzz
        contribute but don't dominate). NOT the final scoring approach -
        exists so Module 5 is usable end-to-end on day one.
        """
        weights = [0.20, 0.30, 0.15, 0.05, 0.10, 0.10, 0.10]
        return max(0.0, min(1.0, sum(w * v for w, v in zip(weights, fv))))

    def reload(self):
        """Call after train_ffipn.py finishes, to pick up new weights
        without restarting the FastAPI server."""
        if _MODEL_PATH.exists():
            self.model.load_state_dict(torch.load(_MODEL_PATH, map_location="cpu"))
            self.trained = True
            self.model.eval()
            print("[Module5/FFIPN] Reloaded trained weights.")


ffipn_scorer = FFIPNScorer()
