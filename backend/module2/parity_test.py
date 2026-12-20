"""parity_test.py - old method (no stubs = Phase 1 recipe) vs new method (stub headers)."""
import argparse, json, random, sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import graph_builder as gb

KIND_KEYS = ("kind", "cursor_kind", "node_type", "type")


def load_sample(path, n, seed):
    vul, saf = [], []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            (vul if r["label"] == "vulnerable" else saf).append(r)
    rnd = random.Random(seed)
    k = n // 2
    return rnd.sample(vul, k) + rnd.sample(saf, n - k)


def kinds(pdg):
    c = Counter()
    for _, a in pdg.nodes(data=True):
        v = None
        for key in KIND_KEYS:
            if key in a:
                v = str(a[key])
                break
        c[v] += 1
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jsonl", required=True)
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    recs = load_sample(args.jsonl, args.n, args.seed)
    stats = Counter()
    diffs = []
    shown_keys = False
    for r in recs:
        old = gb.build_graph(r["code"], use_stubs=False)
        new = gb.build_graph(r["code"], use_stubs=True)
        if new.ok and not shown_keys:
            first = next(iter(new.pdg.nodes(data=True)))[1]
            print("node attribute keys:", sorted(first.keys()))
            shown_keys = True
        stats["old_ok"] += old.ok
        stats["new_ok"] += new.ok
        stats["old_errors>0"] += (old.n_errors > 0)
        stats["new_errors>0"] += (new.n_errors > 0)
        ref = r.get("num_pdg_nodes")
        if ref is not None and str(ref).isdigit():
            stats["ref_count"] += 1
            stats["old_matches_dataset"] += (old.ok and old.n_nodes == int(ref))
            stats["new_matches_dataset"] += (new.ok and new.n_nodes == int(ref))
        if old.ok and new.ok:
            same_n = old.n_nodes == new.n_nodes
            ko, kn = kinds(old.pdg), kinds(new.pdg)
            if same_n and ko == kn:
                stats["identical"] += 1
            else:
                stats["different"] += 1
                delta = {k: kn[k] - ko[k] for k in set(ko) | set(kn) if kn[k] != ko[k]}
                diffs.append((r["function_name"], old.n_nodes, new.n_nodes,
                              old.n_errors, new.n_errors, delta))
        else:
            stats["one_side_failed"] += 1
            diffs.append((r["function_name"], f"old={old.stage}", f"new={new.stage}",
                          old.n_errors, new.n_errors, {}))

    print(f"\nsamples: {len(recs)}")
    for k in ("old_ok", "new_ok", "old_errors>0", "new_errors>0",
              "identical", "different", "one_side_failed",
              "ref_count", "old_matches_dataset", "new_matches_dataset"):
        print(f"  {k:22s} {stats[k]}")
    print("\nfirst differences (name, nodes old/new, errors old/new, kind change):")
    for d in diffs[:8]:
        print(" ", d)


if __name__ == "__main__":
    main()