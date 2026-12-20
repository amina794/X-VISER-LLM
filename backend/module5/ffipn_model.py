"""
Module 5: Hybrid Patch Validation - FFIPN Model
Feed-Forward Information-Passing Network: a small MLP that learns how
to WEIGH the validation dimensions together, instead of hardcoding
weights by hand (which is what module4/confidence.py's heuristic
scorer does - useful, but the weights there are engineering judgment,
not learned). FFIPN takes over the "combine everything into one
number" job with a trained, documented model.

Input feature vector (14 floats, each already normalized to [0, 1] by
service.py before this model ever sees them):

  Informational signals (8):
    0: compiles                (1.0 clean / 0.5 unavailable / 0.0 failed)
    1: klee_dynamic             (1.0 non-exploitable / 0.5 unavailable-no-evidence / 0.0 still exploitable)
    2: semantic_fixed            (1.0 Module 2 no longer flags the ORIGINAL vuln type / 0.5 unavailable / 0.0 still flagged)
    3: semantic_conf_drop         (0-1, how much Module 2's confidence dropped for this vuln type)
    4: dependency_safe              (1.0 no risk / 0.5 low risk / 0.0 high risk - breaks callers)
    5: fuzz_stability                 (0-1, fraction of randomized calls survived without crashing)
    6: heuristic_confidence            (Module 4's existing confidence.py score / 100)
    7: no_new_vulnerability             (1.0 patch introduced no NEW vuln type / 0.5 couldn't check /
                                          0.0 Module 2 found a DIFFERENT vuln type in the patched code -
                                          e.g. fixed a buffer overflow but introduced a null-deref)

  Availability flags (6) - tell the network which of the above were
  actually measured vs. defaulted to the 0.5 "neutral" placeholder,
  so a TRAINED network can eventually learn to trust a confident 0.5
  less than a measured one (an untrained/fallback score ignores these
  - see _fallback_weighting below):
    8:  compiles_available
    9:  klee_available
    10: semantic_available
    11: dependency_available
    12: fuzz_available
    13: new_vuln_check_available   (tied to the same Module 2 re-run as #10)

Output: sigmoid -> trust_score in [0, 1] (service.py scales to 0-100).

NOTE ON BACKWARD COMPATIBILITY: earlier versions of this model used a
7-dim input (no dims 7-13). A checkpoint trained on that older shape
will fail to load here (state_dict shape mismatch). FFIPNScorer
catches that specifically and falls back to the untrained heuristic
weighting, with a clear log message, until you re-run train_ffipn.py
against the new 14-dim feature set. Old ffipn_training_log.jsonl rows
(7-length feature_vector) will need to be re-logged or backfilled
with the 6 extra values before they're usable for training again -
see train_ffipn.py's load_real_examples().
"""
import torch
import torch.nn as nn
from pathlib import Path
from typing import List

FEATURE_NAMES = [
    "compiles", "klee_dynamic", "semantic_fixed", "semantic_conf_drop",
    "dependency_safe", "fuzz_stability", "heuristic_confidence", "no_new_vulnerability",
    "compiles_available", "klee_available", "semantic_available",
    "dependency_available", "fuzz_available", "new_vuln_check_available",
]
INPUT_DIM = len(FEATURE_NAMES)  # 14

_MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "models" / "ffipn_model.pth"


class FFIPN(nn.Module):
    """Small feed-forward net: 14 -> 20 -> 10 -> 1, sigmoid output.
    Slightly wider than the original 7 -> 16 -> 8 -> 1 to accommodate
    the extra availability-flag inputs, but still deliberately small -
    this is a WEIGHTING problem over already-meaningful signals, not
    raw perception, so a large network would just overfit on a small
    labeled patch dataset."""

    def __init__(self, input_dim: int = INPUT_DIM):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 20),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(20, 10),
            nn.ReLU(),
            nn.Linear(10, 1),
        )

    def forward(self, x):
        return torch.sigmoid(self.net(x)).squeeze(-1)


class FFIPNScorer:
    """Singleton-style wrapper: loads trained weights if present,
    otherwise falls back to a hand-set reasonable-default weighting
    (documented, not random) so the endpoint still works before you've
    run train_ffipn.py for the first time - or right after this
    feature vector changed shape and an old checkpoint no longer fits."""

    def __init__(self):
        self.model = FFIPN()
        self.trained = False
        self._load()

    def _load(self):
        if not _MODEL_PATH.exists():
            print(f"[Module5/FFIPN] No trained weights at {_MODEL_PATH} yet - using untrained fallback "
                  f"(run train_ffipn.py to train a real model). Falling back to a fixed reasonable weighting.")
            self.model.eval()
            return
        try:
            state = torch.load(_MODEL_PATH, map_location="cpu")
            self.model.load_state_dict(state)
            self.trained = True
            print(f"[Module5/FFIPN] Loaded trained weights from {_MODEL_PATH}")
        except RuntimeError as e:
            # Almost always a shape mismatch - e.g. a checkpoint trained
            # on the previous 7-dim feature vector. Don't crash the
            # server over this: fall back and say exactly why.
            self.trained = False
            print(f"[Module5/FFIPN] Checkpoint at {_MODEL_PATH} doesn't match the current {INPUT_DIM}-dim "
                  f"feature vector ({e}) - likely trained on an older feature set. Using fallback weighting "
                  f"until you re-run train_ffipn.py.")
        except Exception as e:
            self.trained = False
            print(f"[Module5/FFIPN] Found {_MODEL_PATH} but couldn't load it ({e}) - using default weights.")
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
        real weights for the current 14-dim feature shape. Mirrors the
        FFIPN spec's intent: compile + symbolic-execution evidence
        weighted highest as the strongest empirical signals;
        no_new_vulnerability weighted second-highest since a patch that
        trades one bug for a different one must never score well even
        if everything else looks clean. Only uses the 8 INFORMATIONAL
        features (0-7) - the availability flags (8-13) exist to help a
        TRAINED network learn confidence, not to be hand-weighted here.
        NOT the final scoring approach - exists so Module 5 stays usable
        end-to-end before/between training runs.
        """
        weights = [0.18, 0.25, 0.13, 0.04, 0.08, 0.08, 0.08, 0.16]  # sums to 1.00
        informational = fv[:len(weights)]
        return max(0.0, min(1.0, sum(w * v for w, v in zip(weights, informational))))

    def reload(self):
        """Call after train_ffipn.py finishes, to pick up new weights
        without restarting the FastAPI server. Also exposed via
        POST /api/module5/reload-model (see routes.py)."""
        self.model = FFIPN()
        self._load()


ffipn_scorer = FFIPNScorer()
