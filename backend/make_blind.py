import json
from pathlib import Path

src = Path("data/ffipn_batch_records_v1_OLD.jsonl")
out = Path(r"C:\Users\Amina\Desktop\blind_rows.jsonl")
keep = ["scan_id", "patch_id", "kind", "vuln_type", "vuln_line", "vuln_code",
        "original_code", "patched_code", "diff"]
n = 0
with open(out, "w", encoding="utf-8") as f:
    for line in src.read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            f.write(json.dumps({k: r.get(k) for k in keep}) + "\n")
            n += 1
print(n, "rows ->", out)