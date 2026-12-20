import json
rows = [json.loads(l) for l in open(r"D:\X-VISER_project\blind_rows.jsonl", encoding="utf-8") if l.strip()]
lab = json.load(open(r"D:\X-VISER_project\ffipn_labels_claude.json", encoding="utf-8"))
ans = {int(k): v for k, v in json.load(open(r"D:\X-VISER_project\spotcheck_answers.json")).items()}
print("sample label keys:", list(lab.keys())[:3])
print("sample label values:", list(lab.values())[:3])

def get(k):
    r = rows[k - 1]
    pid, sid = r["patch_id"], r["scan_id"]
    for cand in (pid, sid + "|" + pid, sid + "_" + pid, sid + ":" + pid, sid + "/" + pid, str(k), str(k - 1)):
        if cand in lab:
            v = lab[cand]
            return v.get("label") if isinstance(v, dict) else v
    return None

agree = tot = 0
for k in sorted(ans):
    c = get(k)
    mine = {"g": 1, "b": 0}.get(ans[k])
    res = ""
    if mine is not None and c in (0, 1):
        tot += 1
        agree += int(mine == c)
        res = "MATCH" if mine == c else "DIFFERENT"
    print("row", k, "| you:", ans[k], "| claude:", c, "|", res)
print("agreement: %d / %d" % (agree, tot))
