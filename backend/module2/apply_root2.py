import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
p = HERE / "model_scorer.py"
shutil.copy(p, str(p) + ".bak_root2")
t = p.read_text(encoding="utf-8")


def sub(old, new):
    global t
    assert t.count(old) == 1, f"expected exactly 1 match for:\n{old[:90]}"
    t = t.replace(old, new)


# 1) recognise the root node by its KIND (its "type" attribute is not TRANSLATION_UNIT)
sub('types = [pdg.nodes[i].get("type") for i in nodes]',
    'types = [("TRANSLATION_UNIT" if str(pdg.nodes[i].get("kind")).endswith("TRANSLATION_UNIT")\n'
    '                  else pdg.nodes[i].get("type")) for i in nodes]')

# 2) new mode flag
sub('_ROOT_NEUTRAL = os.environ.get("XVISER_ROOT_MODE", "path") == "neutral"',
    '_ROOT_NEUTRAL = os.environ.get("XVISER_ROOT_MODE", "path") == "neutral"\n'
    '_ROOT_MEAN = os.environ.get("XVISER_ROOT_MODE", "path") == "mean"')

# 3) average embedding of 64 random Linux-style temp paths (fixed seed)
sub('self.neutral = fe.get_node_embeddings_batch(["FUNC"])[0].float()',
    'self.neutral = fe.get_node_embeddings_batch(["FUNC"])[0].float()\n'
    '        if _ROOT_MEAN:\n'
    '            import random as _random\n'
    '            _r = _random.Random(0)\n'
    '            _alpha = "abcdefghijklmnopqrstuvwxyz0123456789_"\n'
    '            _names = ["/tmp/tmp" + "".join(_r.choice(_alpha) for _ in range(8)) + ".c" for _ in range(64)]\n'
    '            self.root_mean = fe.get_node_embeddings_batch(_names).float().mean(dim=0)')

# 4) use it for the root node (before normalising, like the other masks)
sub('x[leaky] = self.neutral',
    'x[leaky] = self.neutral\n'
    '        if _ROOT_MEAN:\n'
    '            roots = [i for i, ty in enumerate(types) if ty == "TRANSLATION_UNIT"]\n'
    '            if roots:\n'
    '                x[roots] = self.root_mean')

p.write_text(t, encoding="utf-8", newline="\n")
print("OK model_scorer.py (backup: model_scorer.py.bak_root2)")