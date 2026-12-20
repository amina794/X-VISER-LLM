import json
rows = [json.loads(l) for l in open(r"D:\X-VISER_project\blind_rows.jsonl", encoding="utf-8") if l.strip()]
lab = json.load(open(r"D:\X-VISER_project\ffipn_labels_claude.json", encoding="utf-8"))
print("rows:", len(rows), "| labels type:", type(lab).__name__, "| keys:", list(rows[0].keys()))
HIDE = ("label", "trust", "verdict", "feature", "dimension", "claude", "score")
TARGET = [26, 27, 28, 29, 48, 56, 94, 98]
ans = {}
for k in TARGET:
    r = rows[k - 1]
    print("\n" + "=" * 70)
    print("ROW", k)
    for key, v in r.items():
        if any(h in key.lower() for h in HIDE):
            continue
        s = v if isinstance(v, str) else json.dumps(v)
        print("--", key, ":")
        print(s[:1800])
    while True:
        a = input("\nROW %d -> good/bad? (g / b / s=skip): " % k).strip().lower()
        if a in ("g", "b", "s"):
            break
    ans[k] = a

def claude_label(k):
    if isinstance(lab, list):
        return lab[k - 1]
    return lab.get(str(k), lab.get(k))

print("\n" + "=" * 70)
agree = tot = 0
for k in TARGET:
    c = claude_label(k)
    mine = {"g": 1, "b": 0}.get(ans[k])
    ok = ""
    if mine is not None and c in (0, 1):
        tot += 1
        agree += int(mine == c)
        ok = "MATCH" if mine == c else "DIFFERENT"
    print("row", k, "| you:", ans[k], "| claude:", c, "|", ok)
print("agreement: %d / %d" % (agree, tot))
json.dump(ans, open(r"D:\X-VISER_project\spotcheck_answers.json", "w"))
