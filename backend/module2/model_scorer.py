"""
model_scorer.py - X-VISER Module 2: GraphGPS inference (Juliet graph-level model)

Same recipe as training (juliet_train.py / feature_extraction.py / prepare_index_and_leak_mask.py):
  function code -> 4-line include prefix -> libclang parse -> PDG (main-file nodes only)
  -> GraphCodeBERT node embeddings (max 64 tokens, masked mean)
  -> leaky nodes (bad/good identifiers + the function's own name) := embedding of "FUNC"
  -> (x - mean) / std -> VulnerabilityGraphTransformer -> graph_score (sigmoid)
  -> vulnerable if graph_score >= threshold (0.56, tuned on the validation set)
"""
from __future__ import annotations

import os
import platform
import re
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

os.environ.setdefault("HF_HUB_OFFLINE", "1")  # GraphCodeBERT is loaded from a local folder

import torch

HERE = Path(__file__).resolve().parent
MODEL_DIR = HERE / "models" / "juliet_v1"
GCB_DIR = HERE / "models" / "graphcodebert-base"

PREFIX = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\n"  # exactly as in training
MAX_NODES = 1500
# 1 = stub headers (default, F1 0.795 vs 0.747 on 200 held-out). 0 = Phase-1 behaviour.
USE_STUBS = os.environ.get("XVISER_USE_STUBS", "1") == "1"
_ROOT_NEUTRAL = os.environ.get("XVISER_ROOT_MODE", "path") == "neutral"
_ROOT_MEAN = os.environ.get("XVISER_ROOT_MODE", "path") == "mean"
_LEAK_RE = re.compile(r"bad|good", re.I)


class ScoringError(Exception):
    pass


def _setup_paths():
    src = None
    for base in (HERE.parent, HERE.parent.parent):
        cand = base / "module1_code_representation" / "src"
        if cand.is_dir():
            src = cand
            break
    if src is None:
        raise FileNotFoundError("module1_code_representation/src not found (looked next to backend/)")
    for p in (str(src), str(HERE)):
        if p not in sys.path:
            sys.path.insert(0, p)


class ModelScorer:
    def __init__(self, model_dir=MODEL_DIR, gcb_dir=GCB_DIR, extra_clang_args: Optional[List[str]] = None):
        _setup_paths()
        import clang.cindex as ci
        from pdg_builder import PDGBuilder
        import feature_extraction as fe
        from graph_transformer import VulnerabilityGraphTransformer

        # Inside the running backend, Module 1 may already have loaded libclang, and calling
        # set_library_file() after that raises. So only set it if nothing has loaded it yet.
        if not ci.Config.loaded:
            lib = os.environ.get("CLANG_LIBRARY_FILE") or os.environ.get("LIBCLANG_PATH")
            if lib and os.path.exists(lib):
                ci.Config.set_library_file(lib)

        self.fe = fe
        fe._CODEBERT_MODEL_NAME = str(gcb_dir)          # local folder, no internet
        self.extra_clang_args = list(extra_clang_args or [])
        self._index = ci.Index.create()
        self._pdg = PDGBuilder(verbose=False)
        print("[ModelScorer] libclang:", ci.Config.library_file or "(bundled with the pip wheel)")

        model_dir = Path(model_dir)
        pre = self._load(model_dir / "graphgps_juliet_preprocessing.pt")
        self.mean = pre["mean"].float()
        self.std = pre["std"].float()
        self.threshold = float(pre["threshold"])

        self.model = VulnerabilityGraphTransformer(input_dim=768, hidden_dim=256,
                                                   num_layers=4, num_heads=8)
        self.model.load_state_dict(self._load(model_dir / "graphgps_juliet_best.pth"), strict=True)
        self.model.eval()

        self.neutral = fe.get_node_embeddings_batch(["FUNC"])[0].float()
        if _ROOT_MEAN:
            import random as _random
            _r = _random.Random(0)
            _alpha = "abcdefghijklmnopqrstuvwxyz0123456789_"
            _names = ["/tmp/tmp" + "".join(_r.choice(_alpha) for _ in range(8)) + ".c" for _ in range(64)]
            self.root_mean = fe.get_node_embeddings_batch(_names).float().mean(dim=0)  # replaces leaky nodes
        print(f"[ModelScorer] ready | threshold {self.threshold} | clang extra args {self.extra_clang_args}")

    @staticmethod
    def _load(path):
        try:
            return torch.load(path, map_location="cpu", weights_only=True)
        except Exception:
            return torch.load(path, map_location="cpu", weights_only=False)

    # ---------------------------------------------------------------- parsing
    def _clang_args(self, cpp: bool) -> List[str]:
        args = ["-std=c++17" if cpp else "-std=c11", "-I./", "-DNDEBUG"]  # same as ast_generator.py
        env = os.environ.get("X_VISER_EXTRA_INCLUDES", "")
        if env:
            sep = ";" if platform.system() == "Windows" else ":"
            args += [f"-I{p}" for p in env.split(sep) if p]
        return args + self.extra_clang_args

    def _parse(self, source: str, cpp: bool):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".cpp" if cpp else ".c",
                                         delete=False, encoding="utf-8") as tmp:
            tmp.write(source)
            path = tmp.name
        try:
            return self._index.parse(path, args=self._clang_args(cpp)), path
        except Exception:
            Path(path).unlink(missing_ok=True)
            raise

    # ---------------------------------------------------------------- scoring
    def score_function(self, func_code: str, cpp: bool = False) -> Dict:
        """Score ONE function (the unit the model was trained on)."""
        import graph_builder as gb          # the ONE shared graph builder
        res = gb.build_graph(func_code, cpp=cpp, use_stubs=USE_STUBS, linux_target=False,
                             extra_args=self.extra_clang_args, max_nodes=MAX_NODES)
        if not res.ok:
            raise ScoringError(f"{res.stage}: {res.error}")
        pdg = res.pdg
        n = res.n_nodes

        data = self.fe.pdg_to_pyg_data(pdg, "safe", None)     # label is a dummy, only x/edges are used
        nodes = list(pdg.nodes())                              # same order as data.x
        texts = [self.fe._node_text(pdg.nodes[i]) for i in nodes]
        types = [("TRANSLATION_UNIT" if str(pdg.nodes[i].get("kind")).endswith("TRANSLATION_UNIT")
                  else pdg.nodes[i].get("type")) for i in nodes]
        p, n_masked = self._probability(data.x, data.edge_index, texts, types)
        return {"probability": p, "is_vulnerable": p >= self.threshold,
                "threshold": self.threshold, "num_nodes": n, "masked_nodes": n_masked}

    @torch.no_grad()
    def _probability(self, x, edge_index, texts, types):
        from torch_geometric.data import Batch, Data
        x = x.float().clone()
        leaky = [i for i, (t, ty) in enumerate(zip(texts, types))
                 if ty == "FUNCTION_DECL" or _LEAK_RE.search(t or "")
                 or (_ROOT_NEUTRAL and ty == "TRANSLATION_UNIT")]
        if leaky:
            x[leaky] = self.neutral
        if _ROOT_MEAN:
            roots = [i for i, ty in enumerate(types) if ty == "TRANSLATION_UNIT"]
            if roots:
                x[roots] = self.root_mean                            # same as training: mask BEFORE normalising
        x = (x - self.mean) / self.std
        batch = Batch.from_data_list([Data(x=x, edge_index=edge_index)])
        out = self.model(batch)
        self.model.attention_weights = []                      # do not keep attention tensors alive
        return float(out["graph_score"].view(-1)[0]), len(leaky)

    # ---------------------------------------------------------------- whole files
    def split_functions(self, source: str, cpp: bool = False) -> List[Dict]:
        tu, path = self._parse(source, cpp)
        try:
            main = tu.spelling
            lines = source.splitlines()
            funcs = []
            for c in tu.cursor.get_children():
                if (c.kind.name == "FUNCTION_DECL" and c.is_definition()
                        and c.location.file is not None and str(c.location.file) == main):
                    s, e = c.extent.start.line, c.extent.end.line
                    funcs.append({"name": c.spelling, "start_line": s, "end_line": e,
                                  "code": "\n".join(lines[s - 1:e])})
            return funcs
        finally:
            Path(path).unlink(missing_ok=True)

    def score_file(self, source: str, cpp: bool = False) -> Dict:
        """The model was trained on single functions, so a file is scored function by function."""
        funcs = self.split_functions(source, cpp) or [
            {"name": "<whole file>", "start_line": 1, "end_line": len(source.splitlines()), "code": source}]
        results = []
        for f in funcs:
            try:
                r = self.score_function(f["code"], cpp)
            except Exception as e:
                r = {"probability": None, "is_vulnerable": None, "error": str(e)}
            r.update(name=f["name"], start_line=f["start_line"], end_line=f["end_line"])
            results.append(r)
        scored = [r["probability"] for r in results if r.get("probability") is not None]
        top = max(scored) if scored else None
        return {"file_probability": top,
                "is_vulnerable": (top >= self.threshold) if top is not None else None,
                "threshold": self.threshold, "functions": results}


_scorer: Optional[ModelScorer] = None


def get_scorer() -> ModelScorer:
    global _scorer
    if _scorer is None:
        _scorer = ModelScorer()
    return _scorer