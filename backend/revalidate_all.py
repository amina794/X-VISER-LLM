import argparse
import getpass
import json
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "data" / "ffipn_batch_records.jsonl"
DST = ROOT / "data" / "ffipn_batch_records_v2.jsonl"


def read_jsonl(p):
    out = []
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:5000")
    ap.add_argument("--email", default="")
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()

    email = a.email or input("email: ").strip()
    pw = getpass.getpass("password: ")
    r = requests.post(f"{a.base}/api/auth/login", json={"email": email, "password": pw}, timeout=30)
    r.raise_for_status()
    hdr = {"Authorization": "Bearer " + r.json()["access_token"]}

    rows = read_jsonl(SRC)
    done = {d["scan_id"] + ":" + d["patch_id"] for d in read_jsonl(DST)}
    todo = [x for x in rows if x["scan_id"] + ":" + x["patch_id"] not in done]
    if a.limit:
        todo = todo[: a.limit]
    print(f"{len(rows)} rows, {len(done)} already re-validated, {len(todo)} to do")

    t_all = time.time()
    for n, x in enumerate(todo, 1):
        t0 = time.time()
        try:
            r = requests.post(
                f"{a.base}/api/module5/validate/{x['scan_id']}/{x['vuln_index']}/{x['patch_id']}",
                headers=hdr, json={"run_fuzz": True, "fuzz_iterations": 200}, timeout=900)
            r.raise_for_status()
            res = r.json()
            y = dict(x)
            y["feature_vector_v1"] = x["feature_vector"]
            y["dimension_status_v1"] = x.get("dimension_status")
            y["feature_vector"] = res["feature_vector"]
            y["trust_score"] = res["trust_score"]
            y["verdict"] = res["verdict"]
            y["dimension_status"] = {k: d.get("status") for k, d in res.get("dimensions", {}).items()}
            with open(DST, "a", encoding="utf-8") as f:
                f.write(json.dumps(y) + "\n")
            print(f"[{n}/{len(todo)}] {x['file']} {x['patch_id']}: trust {res['trust_score']} {res['verdict']} ({time.time() - t0:.0f}s)")
        except Exception as e:
            print(f"[{n}/{len(todo)}] {x['file']} {x['patch_id']} ERROR {type(e).__name__}: {e}")
    print(f"FINISHED in {(time.time() - t_all) / 60:.1f} min")


main()