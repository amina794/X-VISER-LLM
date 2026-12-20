"""
feature_extraction.py

Bridges Module 1's PDG output (a networkx DiGraph) to the exact PyTorch
Geometric `Data` format VulnerabilityGraphTransformer expects:
  - data.x          : [num_nodes, 768] GraphCodeBERT embeddings
  - data.edge_index : [2, num_edges] PDG edges
  - data.y          : graph-level label (0=safe, 1=vulnerable)
  - data.y_type     : vulnerability-type class index (0-5, matching
                       VulnerabilityGraphTransformer.vuln_types exactly)

THIS WAS MISSING ENTIRELY BEFORE - detector.py's analyze_code() never
called the model at all, and no code anywhere converted Module 1's
AST/PDG into a tensor the model could consume. This file is that
missing bridge.

Requires (on the machine that actually runs this - not this sandbox,
which has no internet to install them):
    pip install torch torch_geometric transformers --break-system-packages
"""
from __future__ import annotations

from typing import Dict, List, Optional

import networkx as nx


def _save_checkpoint_versioned(obj, checkpoint_dir, tag: str, step: int, keep_last: int = 2) -> None:
    """
    Saves a checkpoint under a NEW, unique filename every time
    (`{tag}.step{step:08d}.pt`) - NEVER overwrites an existing file.

    FIXED (replaces the earlier tmp-file-then-rename "atomic save"
    approach entirely): that approach assumed os.replace() is atomic on
    Google Drive's FUSE mount the way it is on a real local filesystem.
    Confirmed for real that this assumption is FALSE - a failed
    replace() (Drive FUSE lag) didn't just fail cleanly; it left the
    PREVIOUS, previously-valid checkpoint corrupted too, even though
    that file was never supposed to be touched by a failed rename. Drive
    FUSE's rename apparently isn't truly atomic under the hood.

    The only way to make this genuinely safe on Drive is to never
    overwrite a filename that already has valid data in it. Writing to
    a brand-new path every time means a failed/partial write only ever
    produces a partial NEW file with a name nothing will try to load -
    the previous good checkpoint is physically a different file, on
    disk, untouched, no matter how the new write goes.

    `keep_last` old versions are pruned after a successful write so this
    doesn't grow unbounded (best-effort - a leftover extra version from
    a failed prune is harmless, just uses a bit more space).
    """
    import torch
    from pathlib import Path
    checkpoint_dir = Path(checkpoint_dir)
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    fname = checkpoint_dir / f"{tag}.step{step:08d}.pt"
    torch.save(obj, fname)

    existing = sorted(checkpoint_dir.glob(f"{tag}.step*.pt"))
    for old in existing[:-keep_last] if keep_last > 0 else existing:
        if old != fname:
            try:
                old.unlink()
            except OSError:
                pass  # best-effort - a stray old version left behind is harmless


def _load_latest_checkpoint(checkpoint_dir, tag: str):
    """
    Finds the newest checkpoint for `tag` and loads it. If the newest
    one turns out to be corrupted/unreadable (e.g. a write that was
    interrupted right as this ran), falls back to the next-newest one
    instead of giving up - since old versions are kept specifically for
    this. Returns None if no valid checkpoint exists at all (fresh
    start).
    """
    import torch
    from pathlib import Path
    checkpoint_dir = Path(checkpoint_dir)
    if not checkpoint_dir.exists():
        return None
    candidates = sorted(checkpoint_dir.glob(f"{tag}.step*.pt"), reverse=True)  # newest first
    for c in candidates:
        try:
            obj = torch.load(c, weights_only=False)
            return obj, c
        except Exception as e:
            print(f"[checkpoint] {c.name} is corrupted/unreadable ({e}) - trying an older version")
            continue
    return None


# Must match VulnerabilityGraphTransformer.vuln_types EXACTLY (order
# matters - this list IS the label-to-index mapping used everywhere).
VULN_TYPES = [
    'Buffer Overflow',
    'Use-After-Free',
    'Format String',
    'Integer Overflow',
    'Null Pointer Dereference',
    'Command Injection',
]
VULN_TYPE_TO_INDEX = {name: i for i, name in enumerate(VULN_TYPES)}

_CODEBERT_MODEL_NAME = "microsoft/graphcodebert-base"
_EMBEDDING_DIM = 768  # must match VulnerabilityGraphTransformer(input_dim=768)

_tokenizer = None
_codebert_model = None
_codebert_device = None

# How many node-text snippets get embedded in a single CodeBERT forward
# pass. FIXED (was the real bottleneck): the original get_node_embedding()
# ran ONE node through the model at a time, on whatever device the model
# defaulted to (CPU) - it was never moved to GPU even when one was
# available, so a Colab GPU runtime bought nothing. On CPU, one 768-dim
# transformer forward pass per PDG node, across ~87k functions x ~20-30
# nodes each, is the actual multi-day bottleneck - well beyond the
# libclang parsing step. Batching + GPU together are what fix this.
_EMBED_BATCH_SIZE = 64


def _load_codebert(device: Optional["torch.device"] = None):
    """Lazy singleton load - the ~500MB pretrained model is only
    downloaded/loaded the first time this is actually called, not at
    import time (so importing this module doesn't require internet or
    the weights to already be cached).

    FIXED: now actually moves the model to `device` (GPU if available
    and not explicitly overridden) and remembers which device it's on,
    so callers can move their input tensors to match."""
    global _tokenizer, _codebert_model, _codebert_device
    if _codebert_model is None:
        import torch
        from transformers import AutoTokenizer, AutoModel
        if device is None:
            device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        _tokenizer = AutoTokenizer.from_pretrained(_CODEBERT_MODEL_NAME)
        _codebert_model = AutoModel.from_pretrained(_CODEBERT_MODEL_NAME)
        _codebert_model.to(device)
        _codebert_model.eval()
        _codebert_device = device
        print(f"[feature_extraction] GraphCodeBERT loaded on {device}")
    return _tokenizer, _codebert_model, _codebert_device


def get_node_embedding(node_code_snippet: str) -> "torch.Tensor":
    """
    Single-node convenience wrapper (kept for anything that still calls
    it one node at a time, e.g. detector.py's live single-file scan
    path, where batching a handful of nodes isn't worth the complexity).
    Prefer get_node_embeddings_batch() for anything processing many
    functions (dataset building) - see its docstring for why.
    """
    import torch
    tokenizer, model, device = _load_codebert()
    if not node_code_snippet or not node_code_snippet.strip():
        return torch.zeros(_EMBEDDING_DIM)
    inputs = tokenizer(node_code_snippet, return_tensors="pt", truncation=True, max_length=64)
    inputs = {k: v.to(device) for k, v in inputs.items()}
    with torch.no_grad():
        outputs = model(**inputs)
    return outputs.last_hidden_state.mean(dim=1).squeeze(0).cpu()


def get_node_embeddings_batch(node_code_snippets: List[str]) -> "torch.Tensor":
    """
    Embeds MANY node-text snippets in batched GPU forward passes instead
    of one Python-level model call per node. This is the fix for the
    real training bottleneck: a function with e.g. 25 PDG nodes now
    costs ceil(25/_EMBED_BATCH_SIZE) model calls instead of 25.

    Empty/whitespace-only snippets are zero-filled without going through
    the model at all (same behavior as the original per-node version),
    but batched: they're filtered out before tokenization and the zero
    vectors are spliced back into the correct output positions.
    """
    import torch
    tokenizer, model, device = _load_codebert()

    n = len(node_code_snippets)
    out = torch.zeros(n, _EMBEDDING_DIM)
    if n == 0:
        return out

    real_idx = [i for i, s in enumerate(node_code_snippets) if s and s.strip()]
    if not real_idx:
        return out  # every node was empty - all-zero, no model call needed

    real_texts = [node_code_snippets[i] for i in real_idx]

    for start in range(0, len(real_texts), _EMBED_BATCH_SIZE):
        chunk_idx = real_idx[start:start + _EMBED_BATCH_SIZE]
        chunk_texts = real_texts[start:start + _EMBED_BATCH_SIZE]

        inputs = tokenizer(chunk_texts, return_tensors="pt", truncation=True,
                            max_length=64, padding=True)
        inputs = {k: v.to(device) for k, v in inputs.items()}

        with torch.no_grad():
            outputs = model(**inputs)

        # Mean-pool over real (non-padding) tokens only, per sample -
        # padding tokens must NOT count toward the mean or padded-out
        # short snippets would get diluted, wrong embeddings.
        mask = inputs["attention_mask"].unsqueeze(-1).float()          # [B, T, 1]
        summed = (outputs.last_hidden_state * mask).sum(dim=1)         # [B, 768]
        counts = mask.sum(dim=1).clamp(min=1e-9)                       # [B, 1]
        pooled = (summed / counts).cpu()                               # [B, 768]

        for j, idx in enumerate(chunk_idx):
            out[idx] = pooled[j]

    return out


def _node_text(node_attrs: Dict) -> str:
    """
    Extracts a short text snippet to embed for one PDG node, using the
    EXACT attribute names pdg_builder.py's _add_nodes_from_ast() sets:
    'name' (cursor.spelling or cursor.displayname - the actual token/
    identifier text when there is one, e.g. a variable or function
    name), falling back to 'type' (the classified node type, e.g.
    'CALL_EXPR') when there's no spelling (e.g. a bare CONTROL_FLOW
    node), then 'kind' (the raw Clang cursor kind string) as a last
    resort so no node ever embeds as a truly empty string.
    """
    name = node_attrs.get("name")
    if name:
        return str(name)
    node_type = node_attrs.get("type")
    if node_type:
        return str(node_type)
    return str(node_attrs.get("kind") or "")


def get_node_line(node_attrs: Dict) -> int:
    """The confirmed real attribute pdg_builder.py sets is 'line'
    (cursor.location.line) - genuine per-node line numbers, unlike the
    senior's sample where every node had line=0."""
    return int(node_attrs.get("line") or 0)


def pdg_to_pyg_data(pdg: nx.DiGraph, label: str, vulnerability_type: Optional[str] = None) -> "Data":
    """
    Converts one function's PDG (from pdg_builder.PDGBuilder.build_pdg)
    into a PyTorch Geometric Data object ready for
    VulnerabilityGraphTransformer.forward().

    `label`: "vulnerable" or "safe" -> data.y (1 or 0)
    `vulnerability_type`: one of VULN_TYPES, required when label is
        "vulnerable" (a safe function has no type to predict) - must be
        an exact match to VULN_TYPES or this raises, rather than
        silently mismapping to the wrong class index.
    """
    import torch
    from torch_geometric.data import Data

    if pdg.number_of_nodes() == 0:
        raise ValueError("PDG has zero nodes - nothing to convert")

    # networkx node IDs aren't guaranteed to be 0..N-1 contiguous ints -
    # PyG's edge_index REQUIRES that, so build an explicit remapping.
    node_list = list(pdg.nodes())
    node_id_to_idx = {node_id: i for i, node_id in enumerate(node_list)}

    # FIXED: was one get_node_embedding() model call per node (unbatched,
    # CPU-only) - now one batched call (or a few, chunked at
    # _EMBED_BATCH_SIZE) for the whole function's nodes, on GPU when
    # available. See get_node_embeddings_batch()'s docstring.
    node_texts = [_node_text(pdg.nodes[node_id]) for node_id in node_list]
    x = get_node_embeddings_batch(node_texts)  # [num_nodes, 768]

    edges = [[node_id_to_idx[u], node_id_to_idx[v]] for u, v in pdg.edges()
             if u in node_id_to_idx and v in node_id_to_idx]
    if edges:
        edge_index = torch.tensor(edges, dtype=torch.long).t().contiguous()
    else:
        # A single-node or edgeless graph is valid (e.g. a one-line
        # function) - PyG expects an empty-but-correctly-shaped tensor,
        # not a crash.
        edge_index = torch.zeros((2, 0), dtype=torch.long)

    y = torch.tensor([1 if label == "vulnerable" else 0], dtype=torch.long)

    y_type = torch.tensor([-1], dtype=torch.long)  # -1 = "no type" (safe functions)
    if label == "vulnerable":
        if vulnerability_type not in VULN_TYPE_TO_INDEX:
            raise ValueError(
                f"vulnerability_type={vulnerability_type!r} is not one of the 6 classes "
                f"the model knows: {VULN_TYPES}. Check the CWE-to-type mapping upstream."
            )
        y_type = torch.tensor([VULN_TYPE_TO_INDEX[vulnerability_type]], dtype=torch.long)

    # detector.py's train_on_dataset() computes loss as
    # focal_loss(outputs['node_scores'], batch.y_node) - node_scores is
    # per-NODE (shape [total_nodes_in_batch, 2]), so it genuinely needs
    # a per-node target, not a single graph-level one. Juliet/Devign
    # only give a function-level (whole-graph) label, so the standard,
    # defensible simplification is used here: broadcast that one label
    # to every node in the graph. This is an approximation (not every
    # node in a "bad" function is individually the flaw), documented as
    # such rather than left implicit.
    num_nodes = len(node_list)
    y_node = y.repeat(num_nodes)
    y_node_type = y_type.repeat(num_nodes)

    # Per-node line numbers, same order as `x` - carried on the Data
    # object itself so inference (detector.py) can map node_scores
    # (which come back in this same node order) to real source lines.
    node_lines = torch.tensor(
        [get_node_line(pdg.nodes[n]) for n in node_list], dtype=torch.long
    )

    return Data(x=x, edge_index=edge_index, y=y, y_type=y_type,
                y_node=y_node, y_node_type=y_node_type,
                node_lines=node_lines, num_nodes=num_nodes)


def build_dataset_from_jsonl(
    jsonl_records: List[Dict],
    pdg_builder,
    ast_generator,
    pdgs: Optional[List] = None,
    checkpoint_path: Optional[str] = None,
    checkpoint_every: int = 2000,
) -> List["Data"]:
    """
    Takes the labeled records juliet_pipeline.py / devign_pipeline.py
    write out (source_file, code, label, vulnerability_type, ...) and
    produces a list of PyG Data objects ready for a DataLoader.

    `pdgs`: FIXED - the original version always re-ran Module 1
        (libclang AST+PDG) on every record here, even though
        juliet_pipeline.py/devign_pipeline.py had already built and then
        discarded that exact PDG once already. Pass the matching
        `*.pdgs.pkl` list (same order as the .jsonl, produced by the
        updated pipeline scripts) to skip re-parsing entirely; only
        records with no corresponding PDG (or when `pdgs` is omitted)
        fall back to parsing here.

    `checkpoint_path` / `checkpoint_every`: FIXED - Colab's free tier
        disconnects mid-run, and the original version held everything
        in memory with no way to resume, losing all progress on
        disconnect. `checkpoint_path` (e.g. ".../train_graphs.pt") is
        used as a NAMING TEMPLATE, not a literal file written to
        directly - see _save_checkpoint_versioned()/_load_latest_
        checkpoint() above for why: Google Drive's rename is not
        reliably atomic, so every save goes to a new uniquely-numbered
        file (".../train_graphs.step00030000.pt" etc.) instead of
        overwriting the same path, and loading picks the newest one
        that actually loads successfully. `checkpoint_every` default
        raised from 200 to 2000 to also keep the number of versioned
        files (and the Drive storage/version-history they use) down to
        a reasonable count across a ~88k-record run.
    """
    import tempfile
    from pathlib import Path

    data_list: List["Data"] = []
    start_idx = 0
    ckpt_dir = Path(checkpoint_path).parent if checkpoint_path else None
    ckpt_tag = Path(checkpoint_path).stem if checkpoint_path else None  # e.g. "train_graphs"

    if ckpt_dir is not None:
        loaded = _load_latest_checkpoint(ckpt_dir, ckpt_tag)
        if loaded is not None:
            checkpoint, ckpt_file = loaded
            data_list = checkpoint["data_list"]
            start_idx = checkpoint["next_index"]
            print(f"[feature_extraction] resuming from checkpoint {ckpt_file.name}: "
                  f"{len(data_list)} graphs already built, continuing at record {start_idx}")
        else:
            print(f"[feature_extraction] no usable checkpoint found for '{ckpt_tag}' - starting from record 0")

    skipped = 0
    fail_stages = {}
    for i in range(start_idx, len(jsonl_records)):
        record = jsonl_records[i]
        pdg = pdgs[i] if pdgs is not None else None

        if pdg is None:
            import graph_builder as gb      # the ONE shared builder (same one the backend uses)
            cpp = "cpp" in record.get("source_file", "")
            res = gb.build_graph(record["code"], cpp=cpp, use_stubs=gb.DEFAULT_USE_STUBS)
            if not res.ok:
                print(f"[feature_extraction] SKIP {record.get('function_name')} ({res.stage}: {res.error})")
                skipped += 1
                fail_stages[res.stage] = fail_stages.get(res.stage, 0) + 1
                continue
            pdg = res.pdg

        try:
            data = pdg_to_pyg_data(
                pdg, record["label"],
                record.get("vulnerability_type") if record["label"] == "vulnerable" else None,
            )
            data_list.append(data)
        except Exception as e:
            print(f"[feature_extraction] SKIP {record.get('function_name')} (embed/convert failed): {e}")
            skipped += 1

        if (i + 1) % 50 == 0 or (i + 1) == len(jsonl_records):
            print(f"[feature_extraction] {i + 1}/{len(jsonl_records)} processed "
                  f"({len(data_list)} built, {skipped} skipped {fail_stages})")

        if ckpt_dir is not None and (i + 1) % checkpoint_every == 0:
            # FIXED: a checkpoint-save that fails must NEVER crash the
            # whole multi-hour run - and since _save_checkpoint_versioned
            # writes to a brand-new filename every time (see its
            # docstring for why), a failure here can only ever leave a
            # partial NEW file behind - every previously-saved version
            # stays exactly as it was, genuinely untouched.
            try:
                _save_checkpoint_versioned({"data_list": data_list, "next_index": i + 1}, ckpt_dir, ckpt_tag, step=i + 1)
                print(f"[feature_extraction] checkpoint saved at record {i + 1} "
                      f"-> {ckpt_dir}/{ckpt_tag}.step{i + 1:08d}.pt")
            except Exception as e:
                print(f"[feature_extraction] WARNING: checkpoint save at record {i + 1} failed ({e}) - "
                      f"continuing anyway, will retry at the next checkpoint interval. "
                      f"Previously saved checkpoints are unaffected.")

    if ckpt_dir is not None:
        try:
            _save_checkpoint_versioned({"data_list": data_list, "next_index": len(jsonl_records)},
                                        ckpt_dir, ckpt_tag, step=len(jsonl_records))
        except Exception as e:
            print(f"[feature_extraction] WARNING: final checkpoint save failed ({e}) - "
                  f"the last periodic checkpoint above is still available.")

    print(f"[feature_extraction] built {len(data_list)} graphs, skipped {skipped}")
    return data_list
