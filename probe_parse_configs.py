"""
probe_parse_configs.py - which clang settings on THIS machine reproduce the
graphs the model was trained on (built on Colab, where the standard headers
were apparently not fully available)?

Part 1: the 3 known Juliet functions from test_module1_match.py
        (exact node-line comparison, plus the clang errors per setting).
Part 2 (optional, stronger): N random Juliet functions from
        juliet_labeled.jsonl, comparing node counts with the training
        graphs recorded in juliet_index_meta.csv.

Usage (project root, venv active):
    python probe_parse_configs.py
    python probe_parse_configs.py juliet_labeled.jsonl juliet_index_meta.csv 300
"""
import csv
import json
import random
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "module1_code_representation" / "src"))

import ast_generator  # noqa: E402  (sets the libclang path)
import clang.cindex  # noqa: E402
from pdg_builder import PDGBuilder  # noqa: E402
from test_module1_match import CASES, PREFIX  # noqa: E402

BASE_C = ["-std=c11", "-I./", "-DNDEBUG"]
BASE_CPP = ["-std=c++17", "-I./", "-DNDEBUG"]
CONFIGS = {
    "A default (current backend)": [],
    "H Linux target": ["--target=x86_64-pc-linux-gnu"],
    "I Linux target, no MS extensions": ["--target=x86_64-pc-linux-gnu",
                                         "-fno-ms-compatibility", "-fno-ms-extensions"],
    "J Linux target (unknown vendor)": ["--target=x86_64-unknown-linux-gnu"],
}

index = clang.cindex.Index.create()
try:
    print("libclang version:", clang.cindex.conf.lib.clang_getClangVersion())
except Exception as e:  # older bindings
    print("libclang version: (could not read)", e)
pdg_builder = PDGBuilder(verbose=False)


def build(code, suffix, extra):
    with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False, encoding="utf-8") as tmp:
        tmp.write(PREFIX)
        tmp.write(code)
        path = tmp.name
    try:
        base = BASE_CPP if suffix == ".cpp" else BASE_C
        tu = index.parse(path, args=base + extra)
        pdg = pdg_builder.build_pdg(tu, {})
        lines = [int(pdg.nodes[n].get("line") or 0) for n in pdg.nodes()]
        errors = [d.spelling for d in tu.diagnostics
                  if d.severity >= clang.cindex.Diagnostic.Error]
        return lines, errors
    finally:
        Path(path).unlink(missing_ok=True)


print("=" * 70)
print("PART 1 - three known functions (exact node lines)")
print("=" * 70)
part1 = {}
for cname, extra in CONFIGS.items():
    ok = 0
    detail = []
    for name, suffix, code, expected in CASES:
        got, errors = build(code, suffix, extra)
        ok += int(got == expected)
        detail.append(f"    {name}: {len(got)} nodes (training {len(expected)})"
                      f"{'  MATCH' if got == expected else ''}"
                      f" | {len(errors)} clang errors"
                      + (f", first: {errors[0][:70]}" if errors else ""))
    part1[cname] = ok
    print(f"\n{cname}: {ok}/{len(CASES)} exact matches")
    print("\n".join(detail))

if len(sys.argv) >= 3:
    jsonl, meta_csv = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 300
    print("\n" + "=" * 70)
    print(f"PART 2 - {n} random Juliet functions (node count vs training)")
    print("=" * 70)
    with open(meta_csv, newline="") as f:
        nodes = {int(r["global_idx"]): int(r["num_nodes"]) for r in csv.DictReader(f)}
    with open(jsonl, encoding="utf-8") as f:
        recs = [json.loads(l) for l in f]
    sample = random.Random(0).sample(range(len(recs)), n)
    for cname, extra in CONFIGS.items():
        exact = within1 = 0
        for gid in sample:
            r = recs[gid]
            suffix = ".cpp" if "cpp" in r.get("source_file", "") else ".c"
            got, _ = build(r["code"], suffix, extra)
            exact += int(len(got) == nodes[gid])
            within1 += int(abs(len(got) - nodes[gid]) <= 1)
        print(f"{cname:42s} exact node count {exact / n:6.1%} | within 1 node {within1 / n:6.1%}")

print("\nDone - paste the whole output.")
