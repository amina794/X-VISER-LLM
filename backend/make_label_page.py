import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REC = ROOT / "data" / "ffipn_batch_records.jsonl"
OUT = ROOT / "labeling.html"

rows = []
for line in REC.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    try:
        r = json.loads(line)
    except Exception:
        continue
    rows.append({
        "key": r["scan_id"] + ":" + r["patch_id"],
        "file": r["file"],
        "vuln_type": r.get("vuln_type"),
        "vuln_line": r.get("vuln_line"),
        "vuln_code": r.get("vuln_code"),
        "original": r.get("original_code") or "",
        "patched": r.get("patched_code") or "",
        "diff": r.get("diff") or "",
    })
random.Random(11).shuffle(rows)
data = json.dumps(rows).replace("</", "<\\/")

HTML = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>Patch labeling</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;background:#0f1419;color:#e6e6e6;margin:0;padding:20px}
.wrap{max-width:1100px;margin:auto}
.box{background:#171d24;border:1px solid #2a323c;border-radius:8px;padding:12px;margin-bottom:12px}
.code{font-family:Consolas,monospace;font-size:13px;line-height:1.45;white-space:pre-wrap;word-break:break-word}
.code div{min-height:1.45em}
.add{background:#12361f;color:#8ff0a4}.del{background:#3a1717;color:#ff9b9b}.hunk{color:#79c0ff}
button{border:0;border-radius:6px;padding:12px 22px;font-size:16px;cursor:pointer;color:#fff;margin-right:8px}
.good{background:#1f8f4a}.bad{background:#b3261e}.unsure{background:#555}.nav{background:#2a323c}
.help{font-size:13px;color:#9aa7b4;line-height:1.5}
h3{margin:0 0 6px}
</style></head><body><div class="wrap">
<div class="box"><b id="prog"></b> <span id="counts" class="help"></span>
<div class="help">Keys: <b>G</b> = good fix, <b>B</b> = bad fix, <b>U</b> = unsure, Left/Right = move.</div></div>
<div class="box help"><b>Rule:</b> GOOD only if (1) the vulnerability is really gone, (2) the function still does the same job,
and (3) no new bug is introduced (for example strncpy without a terminating zero, wrong size, a new unsafe call).
Otherwise BAD. Be strict and consistent. Use UNSURE if you truly cannot decide (those rows are not used for training).</div>
<div class="box"><h3 id="title"></h3><div class="code" id="vline"></div></div>
<div class="box"><h3>Change (diff)</h3><div class="code" id="diff"></div></div>
<div class="box"><h3>Patched function</h3><div class="code" id="patched"></div></div>
<div>
<button class="good" onclick="setLabel(1)">Good fix (G)</button>
<button class="bad" onclick="setLabel(0)">Bad fix (B)</button>
<button class="unsure" onclick="setLabel('u')">Unsure (U)</button>
<button class="nav" onclick="go(-1)">Prev</button>
<button class="nav" onclick="go(1)">Next</button>
<button class="nav" onclick="exportLabels()">Download labels</button>
</div></div>
<script>
const DATA = __DATA__;
const KEY = "xviser_labels_v1";
let labels = {};
try { labels = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch (e) {}
let i = 0;
for (let k = 0; k < DATA.length; k++) { if (!(DATA[k].key in labels)) { i = k; break; } if (k === DATA.length - 1) i = k; }
function esc(s) { return (s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
function colorDiff(d) {
  return d.split("\n").map(function (l) {
    var e = esc(l);
    if (l.startsWith("+++") || l.startsWith("---")) return "<div>" + e + "</div>";
    if (l.startsWith("@@")) return '<div class="hunk">' + e + "</div>";
    if (l.startsWith("+")) return '<div class="add">' + e + "</div>";
    if (l.startsWith("-")) return '<div class="del">' + e + "</div>";
    return "<div>" + e + "</div>";
  }).join("");
}
function save() { localStorage.setItem(KEY, JSON.stringify(labels)); }
function render() {
  var r = DATA[i];
  var n1 = 0, n0 = 0, nu = 0;
  Object.keys(labels).forEach(function (k) { if (labels[k] === 1) n1++; else if (labels[k] === 0) n0++; else nu++; });
  document.getElementById("prog").textContent = "Patch " + (i + 1) + " / " + DATA.length +
    (r.key in labels ? "   [already labeled: " + labels[r.key] + "]" : "");
  document.getElementById("counts").textContent = "good=" + n1 + "  bad=" + n0 + "  unsure=" + nu;
  document.getElementById("title").textContent = r.vuln_type + " (line " + r.vuln_line + ")";
  document.getElementById("vline").textContent = r.vuln_code || "";
  document.getElementById("diff").innerHTML = colorDiff(r.diff);
  document.getElementById("patched").textContent = r.patched;
}
function setLabel(v) { labels[DATA[i].key] = v; save(); if (i < DATA.length - 1) i++; render(); }
function go(d) { i = Math.max(0, Math.min(DATA.length - 1, i + d)); render(); }
function exportLabels() {
  var blob = new Blob([JSON.stringify(labels, null, 1)], { type: "application/json" });
  var a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "ffipn_labels.json"; a.click();
}
document.addEventListener("keydown", function (e) {
  var k = e.key.toLowerCase();
  if (k === "g") setLabel(1); else if (k === "b") setLabel(0); else if (k === "u") setLabel("u");
  else if (e.key === "ArrowLeft") go(-1); else if (e.key === "ArrowRight") go(1);
});
render();
</script></body></html>
"""

OUT.write_text(HTML.replace("__DATA__", data), encoding="utf-8")
print(f"wrote {OUT} with {len(rows)} patches")