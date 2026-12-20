import sqlite3, pickle, io, csv
from collections import Counter

class Safe(pickle.Unpickler):
    def find_class(self, module, name):
        if module in ("builtins", "collections", "datetime"):
            return super().find_class(module, name)
        raise pickle.UnpicklingError("blocked: %s.%s" % (module, name))

def load(b):
    return Safe(io.BytesIO(b)).load()

cur = sqlite3.connect(r"D:\X-VISER_project\amina_state.db").cursor()
val = {load(k): load(v) for k, v in cur.execute("select k, v from kv where ns='validation_results'")}
scans = {}
for k, v in cur.execute("select k, v from kv where ns='scans_module2'"):
    try:
        scans[load(k)] = load(v)
    except Exception:
        pass

status = Counter(); dyn = Counter(); eng = Counter(); vtype = Counter()
detected = 0; validated = 0
for sid, lst in val.items():
    s = scans.get(sid)
    nd = len(s.get("vulnerabilities", [])) if isinstance(s, dict) else None
    print(sid, "| detected by Module 2:", nd, "| KLEE validated:", len(lst))
    if nd: detected += nd
    validated += len(lst)
    for f in lst:
        status[str(f.get("exploitability_status"))] += 1
        dyn[str(f.get("dynamic_test_result"))[:40]] += 1
        eng[str(f.get("engine"))] += 1
        vtype[str(f.get("vulnerability_type"))] += 1
print("\nTOTAL detected (these scans):", detected, "| KLEE validated:", validated)
print("exploitability_status:", dict(status))
print("dynamic_test_result:", dict(dyn))
print("engine:", dict(eng))
print("vulnerability types:", dict(vtype))

with open(r"D:\X-VISER_project\charts\fe3_klee_findings.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["scan_id", "vulnerability_type", "file_line", "exploitability_status", "confidence", "dynamic_test_result", "engine"])
    for sid, lst in val.items():
        for x in lst:
            w.writerow([sid, x.get("vulnerability_type"), x.get("file_line"), x.get("exploitability_status"), x.get("confidence"), str(x.get("dynamic_test_result"))[:60], x.get("engine")])
print("saved charts\\fe3_klee_findings.csv")
