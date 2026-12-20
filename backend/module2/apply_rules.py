import shutil
from pathlib import Path

p = Path(__file__).resolve().parent / "detector.py"
shutil.copy(p, str(p) + ".bak_rules")
t = p.read_text(encoding="utf-8")

# 1) new helper method, placed right before _analyze_context
anchor = "    def _analyze_context(self, line_lower: str, all_lines: list, line_idx: int) -> float:"
assert t.count(anchor) == 1
helper = '''    def _extra_rule_findings(self, lines: list) -> list:
        """Format String / Integer Overflow / Null Pointer rules (extra_rules.py), same shape as the other rule findings."""
        import extra_rules
        out = []
        for h in extra_rules.find_hits(lines):
            i = h['line'] - 1
            conf = min(h['base_score'] + self._analyze_context(lines[i].lower(), lines, i), 1.0)
            out.append({
                'line': h['line'],
                'code': lines[i].strip()[:120],
                'vulnerability_type': h['vulnerability_type'],
                'confidence_score': round(conf, 3),
                'suggested_fix': h['suggested_fix'],
                'function': h['function'],
                'risk_level': self._get_risk_level(conf),
                'detection_method': 'Rule match'
            })
        return out

'''
t = t.replace(anchor, helper + anchor)

# 2) use it in analyze_code (before the model scores are attached)
a2 = "\n        if vulnerabilities:\n            report = self.model_report(code, filename)"
assert t.count(a2) == 1
t = t.replace(a2, "\n        vulnerabilities.extend(self._extra_rule_findings(lines))\n" + a2)

# 3) heatmap also shows the new rules
a3 = "        return heatmap\n"
assert t.count(a3) == 1
t = t.replace(a3,
              "        for h in self._extra_rule_findings(lines):\n"
              "            k = h['line'] - 1\n"
              "            if 0 <= k < len(heatmap):\n"
              "                heatmap[k]['importance'] = max(heatmap[k]['importance'], round(h['confidence_score'], 3))\n"
              + a3)

p.write_text(t, encoding="utf-8", newline="\n")
print("OK detector.py (backup: detector.py.bak_rules)")