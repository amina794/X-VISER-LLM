import argparse
import getpass
import json
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
CORPUS = ROOT / "ffipn_corpus"
REC = ROOT / "data" / "ffipn_batch_records.jsonl"
ERR = ROOT / "data" / "ffipn_batch_errors.log"


def log_err(msg):
    ERR.parent.mkdir(exist_ok=True)
    with open(ERR, "a", encoding="utf-8") as f:
        f.write(msg + "\n")
    print("   ERROR:", msg)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--count", type=int, default=3)
    ap.add_argument("--base", default="http://127.0.0.1:5000")
    ap.add_argument("--email", default="")
    a = ap.parse_args()

    email = a.email or input("email: ").strip()
    pw = getpass.getpass("password: ")
    r = requests.post(f"{a.base}/api/auth/login", json={"email": email, "password": pw}, timeout=30)
    r.raise_for_status()
    hdr = {"Authorization": "Bearer " + r.json()["access_token"]}

    manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
    done = set()
    if REC.exists():
        for line in REC.read_text(encoding="utf-8").splitlines():
            if line.strip():
                done.add(json.loads(line)["file"])

    files = manifest[a.start - 1: a.start - 1 + a.count]
    total_rows = 0
    t_all = time.time()
    for n, m in enumerate(files, 1):
        if m["file"] in done:
            print(f"[{n}/{len(files)}] {m['file']} already done, skipping")
            continue
        t0 = time.time()
        print(f"[{n}/{len(files)}] {m['file']}")
        try:
            with open(CORPUS / m["file"], "rb") as fh:
                r = requests.post(f"{a.base}/api/module2/detect", headers=hdr,
                                  files={"file": (m["file"], fh, "text/x-c")},
                                  data={"scan_mode": "fast"}, timeout=600)
            r.raise_for_status()
            scan = r.json()
            if "scan_id" not in scan:
                log_err(f"{m['file']}: unexpected detect response keys {list(scan.keys())}")
                continue
            scan_id = scan["scan_id"]
            vulns = scan.get("vulnerabilities", [])
            if not vulns:
                log_err(f"{m['file']}: no findings, skipped")
                continue
            idx = 0
            v = vulns[idx]
            print(f"   scan {scan_id}: {len(vulns)} findings, patching #0 {v.get('vulnerability_type')} line {v.get('line')}")

            r = requests.post(f"{a.base}/api/module4/generate/{scan_id}/{idx}", headers=hdr,
                              params={"deep_verification": "false"}, timeout=900)
            r.raise_for_status()
            gen = r.json()
            cands = [c for c in gen.get("candidates", []) if c.get("patched_code")]
            print(f"   {len(cands)} usable candidates ({time.time() - t0:.0f}s so far)")

            for c in cands:
                r = requests.post(f"{a.base}/api/module5/validate/{scan_id}/{idx}/{c['patch_id']}",
                                  headers=hdr, json={"run_fuzz": True, "fuzz_iterations": 200}, timeout=900)
                r.raise_for_status()
                res = r.json()
                rec = {
                    "file": m["file"], "kind": m["kind"], "function": m["function"],
                    "scan_id": scan_id, "vuln_index": idx,
                    "vuln_type": v.get("vulnerability_type"), "vuln_line": v.get("line"),
                    "vuln_code": v.get("code"),
                    "patch_id": c["patch_id"], "strategy": c.get("strategy"),
                    "llm_confidence": c.get("confidence"), "compiles_cleanly": c.get("compiles_cleanly"),
                    "original_code": c.get("original_code"), "patched_code": c.get("patched_code"),
                    "diff": (c.get("diff") or {}).get("unified"),
                    "feature_vector": res["feature_vector"], "trust_score": res["trust_score"],
                    "verdict": res["verdict"],
                    "dimension_status": {k: d.get("status") for k, d in res.get("dimensions", {}).items()},
                    "label": None,
                }
                with open(REC, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec) + "\n")
                total_rows += 1
                print(f"   patch {c['patch_id']} ({c.get('strategy')}): trust {res['trust_score']} {res['verdict']}")
        except Exception as e:
            log_err(f"{m['file']}: {type(e).__name__}: {e}")
        print(f"   file done in {time.time() - t0:.0f}s")

    print(f"\nFINISHED: {total_rows} new patch rows in {(time.time() - t_all) / 60:.1f} min")


main()