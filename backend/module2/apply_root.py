import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent


def edit(fname, pairs):
    p = HERE / fname
    shutil.copy(p, str(p) + ".bak_root")
    t = p.read_text(encoding="utf-8")
    for old, new in pairs:
        assert t.count(old) == 1, f"{fname}: expected exactly 1 match for:\n{old[:90]}"
        t = t.replace(old, new)
    p.write_text(t, encoding="utf-8", newline="\n")
    print("OK", fname)


edit("graph_builder.py", [
    ('DEFAULT_USE_STUBS = os.environ.get("XVISER_USE_STUBS", "1") == "1"\n',
     'DEFAULT_USE_STUBS = os.environ.get("XVISER_USE_STUBS", "1") == "1"\n'
     '# The root (TRANSLATION_UNIT) node text is the temp-file name = random noise for the embedding.\n'
     '# path: replace it by one fixed Linux-style path | neutral: scorer masks it | raw: old behaviour\n'
     'ROOT_MODE = os.environ.get("XVISER_ROOT_MODE", "path")\n'
     'FIXED_ROOT_PATH = "/tmp/tmpx_fixed0.c"\n'),
    ('        return BuildResult(True, pdg=pdg, n_nodes=n, n_errors=n_err, stage="ok", prefix_lines=plines)',
     '        if ROOT_MODE == "path":\n'
     '            for _, a in pdg.nodes(data=True):\n'
     '                if str(a.get("kind")).endswith("TRANSLATION_UNIT"):\n'
     '                    a["name"] = FIXED_ROOT_PATH\n'
     '        return BuildResult(True, pdg=pdg, n_nodes=n, n_errors=n_err, stage="ok", prefix_lines=plines)'),
])

edit("model_scorer.py", [
    ('USE_STUBS = os.environ.get("XVISER_USE_STUBS", "1") == "1"',
     'USE_STUBS = os.environ.get("XVISER_USE_STUBS", "1") == "1"\n'
     '_ROOT_NEUTRAL = os.environ.get("XVISER_ROOT_MODE", "path") == "neutral"'),
    ('if ty == "FUNCTION_DECL" or _LEAK_RE.search(t or "")]',
     'if ty == "FUNCTION_DECL" or _LEAK_RE.search(t or "")\n'
     '                 or (_ROOT_NEUTRAL and ty == "TRANSLATION_UNIT")]'),
])