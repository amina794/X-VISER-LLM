"""
graph_builder.py - the ONE place where C/C++ source becomes a PDG graph.

Training (dataset builder) and the backend (detector / model_scorer) must BOTH
call build_graph(); never keep a second copy of this logic.

Recipe (identical to the Phase-1 recipe, plus stub headers):
  1. prefix the function with 4 include lines
  2. parse with libclang: -std=c11 (c++17 for C++), -I./, -DNDEBUG,
     -target x86_64-pc-linux-gnu, and the stub header folder (-nostdinc + -isystem stubs)
  3. PDGBuilder.build_pdg keeps ONLY nodes from the main file (headers add none)
  4. any problem -> BuildResult(ok=False, stage=..., error=...), never a half graph
"""
from __future__ import annotations

import os
import sys
import tempfile
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

HERE = Path(__file__).resolve().parent
STUB_DIR = HERE / "stubs"
PREFIX = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\n"
PREFIX_LINES = PREFIX.count("\n")          # 4: node line numbers are shifted by this
MAX_NODES = 1500
DEFAULT_USE_STUBS = os.environ.get("XVISER_USE_STUBS", "1") == "1"
# The root (TRANSLATION_UNIT) node text is the temp-file name = random noise for the embedding.
# path: replace it by one fixed Linux-style path | neutral: scorer masks it | raw: old behaviour
ROOT_MODE = os.environ.get("XVISER_ROOT_MODE", "path")
FIXED_ROOT_PATH = "/tmp/tmpx_fixed0.c"
LINUX_TARGET = ["-target", "x86_64-pc-linux-gnu"]


@dataclass
class BuildResult:
    ok: bool
    pdg: object = None
    n_nodes: int = 0
    n_errors: int = 0       # clang error diagnostics (unresolved names etc.); not fatal by itself
    stage: str = ""         # ok | empty_input | parse | pdg | no_function | empty_graph | too_big
    error: str = ""
    prefix_lines: int = 0


_index = None
_builder = None


def _setup_paths() -> None:
    cands = []
    env = os.environ.get("X_VISER_MODULE1_SRC")
    if env:
        cands.append(Path(env))
    cands += [
        HERE.parent.parent / "module1_code_representation" / "src",   # backend\module2 -> project root
        HERE.parent / "module1_code_representation" / "src",
        HERE / "module1_code_representation" / "src",                 # when this file sits in project root
    ]
    for c in cands:
        if c.exists() and str(c) not in sys.path:
            sys.path.insert(0, str(c))


def _tools():
    global _index, _builder
    if _index is None:
        _setup_paths()
        import clang.cindex as ci
        if not ci.Config.loaded:
            lib = os.environ.get("CLANG_LIBRARY_FILE") or os.environ.get("LIBCLANG_PATH")
            if lib and os.path.exists(lib):
                ci.Config.set_library_file(lib)
        from pdg_builder import PDGBuilder
        _index = ci.Index.create()
        _builder = PDGBuilder(verbose=False)
    return _index, _builder


def clang_args(cpp: bool = False, use_stubs: bool = True, linux_target: bool = True,
               extra_args: Optional[List[str]] = None) -> List[str]:
    args = ["-std=c++17" if cpp else "-std=c11", "-I./", "-DNDEBUG"]
    env = os.environ.get("X_VISER_EXTRA_INCLUDES", "")
    if env:
        sep = ";" if platform.system() == "Windows" else ":"
        args += [f"-I{p}" for p in env.split(sep) if p]
    if use_stubs and STUB_DIR.exists():
        args += ["-nostdinc", "-isystem", str(STUB_DIR)]
    if linux_target:
        args += LINUX_TARGET
    return args + list(extra_args or [])


def _has_main_file_function(tu, path: str) -> bool:
    import clang.cindex as ci
    want = os.path.normcase(os.path.abspath(path))
    kinds = (ci.CursorKind.FUNCTION_DECL, ci.CursorKind.CXX_METHOD,
             ci.CursorKind.CONSTRUCTOR, ci.CursorKind.DESTRUCTOR,
             ci.CursorKind.FUNCTION_TEMPLATE)
    for c in tu.cursor.walk_preorder():
        if c.kind in kinds and c.is_definition():
            f = c.location.file
            if f is not None and os.path.normcase(os.path.abspath(f.name)) == want:
                return True
    return False


def build_graph(code: str, cpp: bool = False, add_prefix: bool = True,
                use_stubs: bool = True, linux_target: bool = True,
                max_nodes: int = MAX_NODES, extra_args: Optional[List[str]] = None) -> BuildResult:
    """Build the PDG for ONE function. Returns BuildResult (never raises)."""
    if not code or not code.strip():
        return BuildResult(False, stage="empty_input", error="empty source")
    try:
        index, builder = _tools()
        import clang.cindex as ci
    except Exception as e:
        return BuildResult(False, stage="parse", error=f"libclang/PDGBuilder unavailable: {e}")

    source = (PREFIX if add_prefix else "") + code
    with tempfile.NamedTemporaryFile(mode="w", suffix=".cpp" if cpp else ".c",
                                     delete=False, encoding="utf-8") as tmp:
        tmp.write(source)
        path = tmp.name
    plines = PREFIX_LINES if add_prefix else 0
    try:
        try:
            tu = index.parse(path, args=clang_args(cpp, use_stubs, linux_target, extra_args))
        except Exception as e:
            return BuildResult(False, stage="parse", error=str(e), prefix_lines=plines)

        n_err = sum(1 for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error)

        if not _has_main_file_function(tu, path):
            return BuildResult(False, n_errors=n_err, stage="no_function",
                               error="no function definition found in the source", prefix_lines=plines)
        try:
            pdg = builder.build_pdg(tu, {})
        except Exception as e:
            return BuildResult(False, n_errors=n_err, stage="pdg", error=str(e), prefix_lines=plines)

        n = pdg.number_of_nodes()
        if n == 0:
            return BuildResult(False, n_errors=n_err, stage="empty_graph",
                               error="parse produced an empty graph", prefix_lines=plines)
        if n > max_nodes:
            return BuildResult(False, n_nodes=n, n_errors=n_err, stage="too_big",
                               error=f"graph has {n} nodes (limit {max_nodes})", prefix_lines=plines)
        if ROOT_MODE == "path":
            for _, a in pdg.nodes(data=True):
                if str(a.get("kind")).endswith("TRANSLATION_UNIT"):
                    a["name"] = FIXED_ROOT_PATH
        return BuildResult(True, pdg=pdg, n_nodes=n, n_errors=n_err, stage="ok", prefix_lines=plines)
    finally:
        Path(path).unlink(missing_ok=True)
