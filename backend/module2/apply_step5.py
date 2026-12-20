from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent


def edit(fname, pairs):
    p = HERE / fname
    shutil.copy(p, str(p) + ".bak_step5")
    t = p.read_text(encoding="utf-8")
    for old, new in pairs:
        assert t.count(old) == 1, f"{fname}: expected exactly 1 match for:\n{old[:80]}"
        t = t.replace(old, new)
    p.write_text(t, encoding="utf-8", newline="\n")
    print("OK", fname)


edit("graph_builder.py", [
    ("def clang_args(cpp: bool = False, use_stubs: bool = True, linux_target: bool = True) -> List[str]:",
     "def clang_args(cpp: bool = False, use_stubs: bool = True, linux_target: bool = True,\n"
     "               extra_args: Optional[List[str]] = None) -> List[str]:"),
    ("    if linux_target:\n        args += LINUX_TARGET\n    return args\n",
     "    if linux_target:\n        args += LINUX_TARGET\n    return args + list(extra_args or [])\n"),
    ("                use_stubs: bool = True, linux_target: bool = True,\n                max_nodes: int = MAX_NODES) -> BuildResult:",
     "                use_stubs: bool = True, linux_target: bool = True,\n"
     "                max_nodes: int = MAX_NODES, extra_args: Optional[List[str]] = None) -> BuildResult:"),
    ("index.parse(path, args=clang_args(cpp, use_stubs, linux_target))",
     "index.parse(path, args=clang_args(cpp, use_stubs, linux_target, extra_args))"),
])

edit("model_scorer.py", [
    ("MAX_NODES = 1500\n_LEAK_RE",
     "MAX_NODES = 1500\n"
     "# 0 = Phase-1 behaviour (no stub headers). 1 = stub headers. Decided by the F1 comparison in Phase 2.\n"
     "USE_STUBS = os.environ.get(\"XVISER_USE_STUBS\", \"0\") == \"1\"\n"
     "_LEAK_RE"),
    ("        tu, path = self._parse(PREFIX + func_code, cpp)\n"
     "        try:\n"
     "            pdg = self._pdg.build_pdg(tu, {})\n"
     "        finally:\n"
     "            Path(path).unlink(missing_ok=True)\n"
     "        n = pdg.number_of_nodes()\n"
     "        if n == 0:\n"
     "            raise ScoringError(\"parse produced an empty graph\")\n"
     "        if n > MAX_NODES:\n"
     "            raise ScoringError(f\"function too large ({n} nodes > {MAX_NODES})\")\n",
     "        import graph_builder as gb          # the ONE shared graph builder\n"
     "        res = gb.build_graph(func_code, cpp=cpp, use_stubs=USE_STUBS, linux_target=False,\n"
     "                             extra_args=self.extra_clang_args, max_nodes=MAX_NODES)\n"
     "        if not res.ok:\n"
     "            raise ScoringError(f\"{res.stage}: {res.error}\")\n"
     "        pdg = res.pdg\n"
     "        n = res.n_nodes\n"),
])