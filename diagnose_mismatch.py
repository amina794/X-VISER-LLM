"""
diagnose_mismatch.py - with the confirmed recipe (libclang 18.1.1 + Linux
target), which Juliet functions still build a different graph than in
training, and do they share a pattern (language, CWE, direction)?

Usage (project root, venv active, CLANG_LIBRARY_FILE set):
    python diagnose_mismatch.py juliet_labeled.jsonl juliet_index_meta.csv 600
"""
import csv
import json
import os
import random
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "module1_code_representation" / "src"))

import ast_generator  # noqa: E402,F401  (sets the libclang path)
import clang.cindex  # noqa: E402
from pdg_builder import PDGBuilder  # noqa: E402

PREFIX = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\n"
TARGET = ["--target=x86_64-pc-linux-gnu"]

jsonl, meta_csv = sys.argv[1], sys.argv[2]
n = int(sys.argv[3]) if len(sys.argv) > 3 else 600

print("libclang:", ast_generator._libclang_path)
print("CLANG_LIBRARY_FILE:", os.environ.get("CLANG_LIBRARY_FILE"))

with open(meta_csv, newline="") as f:
    meta = {int(r["global_idx"]): r for r in csv.DictReader(f)}
with open(jsonl, encoding="utf-8") as f:
    recs = [json.loads(l) for l in f]

index = clang.cindex.Index.create()
pdg_builder = PDGBuilder(verbose=False)


def build(code, suffix, extra):
    with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False, encoding="utf-8") as tmp:
        tmp.write(PREFIX)
        tmp.write(code)
        path = tmp.name
    try:
        base = ["-std=c++17"] if suffix == ".cpp" else ["-std=c11"]
        tu = index.parse(path, args=base + ["-I./", "-DNDEBUG"] + extra)
        pdg = pdg_builder.build_pdg(tu, {})
        errs = [d.spelling for d in tu.diagnostics if d.severity >= clang.cindex.Diagnostic.Error]
        return pdg.number_of_nodes(), errs
    finally:
        Path(path).unlink(missing_ok=True)


sample = random.Random(0).sample(range(len(recs)), n)
total = Counter()
bad = Counter()
bigger = smaller = 0
examples = []
for gid in sample:
    r = recs[gid]
    suffix = ".cpp" if "cpp" in r.get("source_file", "") else ".c"
    got, errs = build(r["code"], suffix, TARGET)
    want = int(meta[gid]["num_nodes"])
    key_lang = suffix
    key_cwe = "CWE-" + r["cwe"]
    total[key_lang] += 1
    total[key_cwe] += 1
    if got != want:
        bad[key_lang] += 1
        bad[key_cwe] += 1
        bigger += got > want
        smaller += got < want
        if len(examples) < 8:
            examples.append((gid, r["source_file"], r["function_name"], got, want,
                             errs[0][:60] if errs else ""))

mism = bigger + smaller
print(f"\nchecked {n} functions: {n - mism} match ({(n - mism) / n:.1%}), {mism} differ")
print(f"  laptop graph BIGGER than training: {bigger} | SMALLER: {smaller}")
print("\nmismatch rate by language:")
for k in (".c", ".cpp"):
    if total[k]:
        print(f"  {k:5s} {bad[k]:4d}/{total[k]:4d}  ({bad[k] / total[k]:.1%})")
print("mismatch rate by CWE:")
for k in sorted(x for x in total if x.startswith("CWE")):
    print(f"  {k:8s} {bad[k]:4d}/{total[k]:4d}  ({bad[k] / total[k]:.1%})")
print("\nexamples (gid | file | function | laptop nodes | training nodes | first clang error):")
for e in examples:
    print("  ", " | ".join(str(x) for x in e))
