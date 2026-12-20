"""
devign_scorer.py - X-VISER Module 2: second GraphGPS model, trained on real-world Devign C functions.

Same recipe as devign_kaggle.py (the training script):
  "#include" header + function code -> libclang parse -> PDG -> GraphCodeBERT node embeddings
  -> (x - mean) / std -> GraphGPS graph head -> sigmoid score; vulnerable if score >= threshold
  (threshold 0.08 tuned on the Devign validation split).
Held-out Devign test: AUC 0.62, F1 0.64. It is supporting evidence only; it never changes
the rule-based confidence_score / risk_level.
"""
from __future__ import annotations

import os
import platform
import tempfile
from pathlib import Path
from typing import Dict, Optional

os.environ.setdefault("HF_HUB_OFFLINE", "1")

import torch

HERE = Path(__file__).resolve().parent
MODEL_DIR = HERE / "models" / "devign_v1"
GCB_DIR = HERE / "models" / "graphcodebert-base"
HEADER = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\n"   # exactly as in training
MAX_NODES = 1500


class DevignScoringError(Exception):
    pass


class DevignScorer:
    def __init__(self, model_dir=MODEL_DIR, gcb_dir=GCB_DIR):
        from model_scorer import _setup_paths
        _setup_paths()
        import clang.cindex as ci
        from pdg_builder import PDGBuilder
        import feature_extraction as fe
        from graph_transformer import VulnerabilityGraphTransformer

        if not ci.Config.loaded:
            lib = os.environ.get("CLANG_LIBRARY_FILE") or os.environ.get("LIBCLANG_PATH")
            if lib and os.path.exists(lib):
                ci.Config.set_library_file(lib)

        self.fe = fe
        fe._CODEBERT_MODEL_NAME = str(gcb_dir)
        self._index = ci.Index.create()
        self._pdg = PDGBuilder(verbose=False)

        try:
            ck = torch.load(Path(model_dir) / "devign_best.pt", map_location="cpu", weights_only=True)
        except Exception:
            ck = torch.load(Path(model_dir) / "devign_best.pt", map_location="cpu", weights_only=False)
        self.mean = ck["feature_mean"].float()
        self.std = ck["feature_std"].float()
        self.threshold = float(ck["threshold"])
        self.model = VulnerabilityGraphTransformer(input_dim=768, hidden_dim=256, num_layers=4, num_heads=8)
        self.model.load_state_dict(ck["model_state"], strict=True)
        self.model.eval()
        self._patch_positional_encoding()
        print(f"[DevignScorer] ready | threshold {self.threshold}")

    def _patch_positional_encoding(self):
        pe = self.model.pos_encoding
        original = pe.forward

        def forward(x, node_indices=None):
            pos = getattr(pe, "_xviser_pos", None)
            if node_indices is None and pos is not None and pos.numel() == x.size(0):
                node_indices = pos
            return original(x, node_indices)

        pe.forward = forward
        pe._xviser_pos = None

    def _clang_args(self, cpp: bool):
        args = ["-std=c++17" if cpp else "-std=c11", "-I./", "-DNDEBUG"]   # same as ast_generator.py
        env = os.environ.get("X_VISER_EXTRA_INCLUDES", "")
        if env:
            sep = ";" if platform.system() == "Windows" else ":"
            args += [f"-I{p}" for p in env.split(sep) if p]
        return args

    @torch.no_grad()
    def score_function(self, func_code: str, cpp: bool = False) -> Dict:
        from torch_geometric.data import Batch, Data
        path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".cpp" if cpp else ".c",
                                             delete=False, encoding="utf-8") as tmp:
                tmp.write(HEADER)
                tmp.write(func_code)
                path = tmp.name
            tu = self._index.parse(path, args=self._clang_args(cpp))
            pdg = self._pdg.build_pdg(tu, {})
        finally:
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        n = pdg.number_of_nodes()
        if n == 0:
            raise DevignScoringError("empty graph")
        if n > MAX_NODES:
            raise DevignScoringError(f"too many nodes ({n} > {MAX_NODES})")
        nodes = list(pdg.nodes())
        pos = {nid: i for i, nid in enumerate(nodes)}
        texts = [self.fe._node_text(pdg.nodes[nid]) for nid in nodes]
        edges = [(pos[u], pos[v]) for u, v in pdg.edges() if u in pos and v in pos]
        x = self.fe.get_node_embeddings_batch(texts).half().float()      # training stored fp16
        e = (torch.tensor(edges, dtype=torch.long).t().contiguous()
             if edges else torch.zeros((2, 0), dtype=torch.long))
        x = (x - self.mean) / self.std
        batch = Batch.from_data_list([Data(x=x, edge_index=e, num_nodes=n)])
        self.model.pos_encoding._xviser_pos = torch.arange(n)
        try:
            out = self.model(batch)
        finally:
            self.model.pos_encoding._xviser_pos = None
        self.model.attention_weights = []
        p = float(out["graph_score"].view(-1)[0])
        return {"probability": p, "is_vulnerable": p >= self.threshold,
                "threshold": self.threshold, "num_nodes": n}
