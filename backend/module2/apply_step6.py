import re
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(fname):
    p = HERE / fname
    shutil.copy(p, str(p) + ".bak_step6")
    return p, p.read_text(encoding="utf-8")


def save(p, t):
    p.write_text(t, encoding="utf-8", newline="\n")
    print("OK", p.name)


# 1) graph_builder: one default switch
p, t = load("graph_builder.py")
old = "MAX_NODES = 1500\n"
assert t.count(old) == 1
t = t.replace(old, old + 'DEFAULT_USE_STUBS = os.environ.get("XVISER_USE_STUBS", "1") == "1"\n')
save(p, t)

# 2) model_scorer: default on
p, t = load("model_scorer.py")
old = 'USE_STUBS = os.environ.get("XVISER_USE_STUBS", "0") == "1"'
assert t.count(old) == 1
t = t.replace(old, 'USE_STUBS = os.environ.get("XVISER_USE_STUBS", "1") == "1"')
t = t.replace("# 0 = Phase-1 behaviour (no stub headers). 1 = stub headers. Decided by the F1 comparison in Phase 2.",
              "# 1 = stub headers (default, F1 0.795 vs 0.747 on 200 held-out). 0 = Phase-1 behaviour.")
save(p, t)

# 3) feature_extraction: dataset builder uses the shared build_graph
p, t = load("feature_extraction.py")
pat = re.compile(
    r"        if pdg is None:\n            suffix = .*?            finally:\n"
    r"                Path\(tmp_path\)\.unlink\(missing_ok=True\)\n", re.S)
assert len(pat.findall(t)) == 1, "dataset-builder block not found exactly once"
new_block = (
    "        if pdg is None:\n"
    "            import graph_builder as gb      # the ONE shared builder (same one the backend uses)\n"
    "            cpp = \"cpp\" in record.get(\"source_file\", \"\")\n"
    "            res = gb.build_graph(record[\"code\"], cpp=cpp, use_stubs=gb.DEFAULT_USE_STUBS)\n"
    "            if not res.ok:\n"
    "                print(f\"[feature_extraction] SKIP {record.get('function_name')} ({res.stage}: {res.error})\")\n"
    "                skipped += 1\n"
    "                fail_stages[res.stage] = fail_stages.get(res.stage, 0) + 1\n"
    "                continue\n"
    "            pdg = res.pdg\n"
)
t = pat.sub(lambda m: new_block, t)

old = "    skipped = 0\n    for i in range(start_idx, len(jsonl_records)):"
assert t.count(old) == 1
t = t.replace(old, "    skipped = 0\n    fail_stages = {}\n    for i in range(start_idx, len(jsonl_records)):")

old = 'f"({len(data_list)} built, {skipped} skipped)")'
assert t.count(old) == 1
t = t.replace(old, 'f"({len(data_list)} built, {skipped} skipped {fail_stages})")')
save(p, t)