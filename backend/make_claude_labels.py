import json
from pathlib import Path

rows = [json.loads(l) for l in
        Path("data/ffipn_batch_records_v1_OLD.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()]
bad = {28, 30, 48, 56, 61, 62, 63, 94, 97, 99}
unsure = {29, 98}
labels = {}
for i, r in enumerate(rows, 1):
    k = f"{r['scan_id']}:{r['patch_id']}"
    labels[k] = "u" if i in unsure else (0 if i in bad else 1)
out = Path(r"C:\Users\Amina\Downloads\ffipn_labels_claude.json")
out.write_text(json.dumps(labels, indent=1), encoding="utf-8")
vals = list(labels.values())
print(len(rows), "rows | good", vals.count(1), "bad", vals.count(0), "unsure", vals.count("u"))