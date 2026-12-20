"""
Module 2: Vulnerability Detector
- Rule patterns (dangerous APIs + context) tell WHERE the problem is (line level).
- GraphGPS graph transformer (trained on Juliet, function level) tells HOW RISKY the
  enclosing function is.
Each finding reports both and says whether they agree.
"""
import hashlib
import os
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

VULN_TYPES = ['Buffer Overflow', 'Use-After-Free', 'Format String',
              'Integer Overflow', 'Null Pointer Dereference', 'Command Injection']


class GraphGPSDetector:
    """Rule locator + GraphGPS function-level risk model."""

    def __init__(self):
        self.use_model = os.environ.get("XVISER_USE_MODEL", "1") != "0"
        self.clang_target = os.environ.get("XVISER_CLANG_TARGET", "linux")  # "linux" or "none"
        self.scorer = None
        self.model = None
        self.model_error = None
        self.use_devign = os.environ.get("XVISER_USE_DEVIGN", "1") != "0"
        self.devign = None
        self.devign_error = None
        self._cache = {}
        self._lock = threading.Lock()
        self.vuln_types = VULN_TYPES

        # Dangerous patterns (location rules)
        self.dangerous_functions = {
            'strcpy': ('Buffer Overflow', 0.95, 'Use strncpy or strlcpy instead'),
            'strcat': ('Buffer Overflow', 0.90, 'Use strncat instead'),
            'gets': ('Buffer Overflow', 0.98, 'Use fgets instead - gets is always unsafe'),
            'sprintf': ('Format String', 0.85, 'Use snprintf instead'),
            'scanf': ('Format String', 0.75, 'Limit input size with format specifiers'),
            'malloc': ('Memory Management', 0.50, 'Check return value for NULL'),
            'free': ('Use-After-Free', 0.60, 'Set pointer to NULL after free()'),
            'memcpy': ('Buffer Overflow', 0.85, 'Ensure destination is large enough'),
            'system': ('Command Injection', 0.80, 'Avoid system() with user input'),
            'popen': ('Command Injection', 0.80, 'Avoid popen() with user input'),
            'strlen': ('Info', 0.20, 'Ensure string is null-terminated'),
        }
        print("[Detector] ready (GraphGPS model loads on the first scan)")

    # ------------------------------------------------------------------ model
    def _get_scorer(self):
        """Load the GraphGPS scorer once. If it cannot load, remember why and fall back to rules."""
        if not self.use_model:
            return None
        with self._lock:
            if self.scorer is None and self.model_error is None:
                try:
                    from model_scorer import ModelScorer
                    extra = ["-target", "x86_64-pc-linux-gnu"] if self.clang_target == "linux" else []
                    self.scorer = ModelScorer(extra_clang_args=extra)
                    self.model = self.scorer.model
                except Exception as e:  # never hide the reason
                    self.model_error = f"{type(e).__name__}: {e}"
                    print(f"[Detector] GraphGPS MODEL UNAVAILABLE - rules only. Reason: {self.model_error}")
        return self.scorer

    def _get_devign(self):
        """Second model (GraphGPS trained on Devign). If it cannot load, remember why; Juliet + rules keep working."""
        if not self.use_devign:
            return None
        with self._lock:
            if self.devign is None and self.devign_error is None:
                try:
                    from devign_scorer import DevignScorer
                    self.devign = DevignScorer()
                except Exception as e:
                    self.devign_error = f"{type(e).__name__}: {e}"
                    print(f"[Detector] Devign MODEL UNAVAILABLE - Juliet model + rules only. Reason: {self.devign_error}")
        return self.devign

    def _add_devign(self, code: str, rep: dict, cpp: bool) -> None:
        """Add the Devign-model score to every function of the Juliet report. Never raises."""
        try:
            dv = self._get_devign()
            if dv is None:
                return
            lines = code.split("\n")
            for f in rep.get("functions", []):
                try:
                    src = "\n".join(lines[f["start_line"] - 1:f["end_line"]])
                    r = dv.score_function(src, cpp)
                    f["devign_probability"] = r["probability"]
                    f["devign_flagged"] = bool(r["is_vulnerable"])
                except Exception:
                    f["devign_probability"] = None
                    f["devign_flagged"] = None
            rep["devign_threshold"] = dv.threshold
        except Exception:
            pass

    def model_report(self, code: str, filename: str = None) -> dict:
        """Function-by-function GraphGPS scores for a whole file (cached by content)."""
        code = (code or "").replace("\r\n", "\n").replace("\r", "\n")
        scorer = self._get_scorer()
        if scorer is None:
            return {"available": False, "error": self.model_error or "model disabled"}
        cpp = bool(filename) and filename.lower().endswith((".cpp", ".cc", ".cxx", ".hpp"))
        key = hashlib.sha256((("cpp:" if cpp else "c:") + code).encode("utf-8", "ignore")).hexdigest()
        with self._lock:
            hit = self._cache.get(key)
        if hit is not None:
            return hit
        try:
            rep = scorer.score_file(code, cpp=cpp)
            rep["available"] = True
            self._add_devign(code, rep, cpp)
        except Exception as e:
            return {"available": False, "error": f"{type(e).__name__}: {e}"}
        with self._lock:
            if len(self._cache) > 200:
                self._cache.clear()
            self._cache[key] = rep
        return rep

    # --------------------------------------------------------------- analysis
    def analyze_code(self, code: str, filename: str = None) -> list:
        """
        Rule matches (line level) + GraphGPS score of the enclosing function.
        confidence_score / risk_level are still the rule-based ones; the model adds
        model_function, model_probability, model_flagged and evidence
        ('both' = rule and model agree, 'rules_only' = model did not flag the function).
        """
        code = (code or "").replace("\r\n", "\n").replace("\r", "\n")
        lines = code.split('\n')
        vulnerabilities = []

        for i, line in enumerate(lines):
            line_num = i + 1
            line_lower = line.lower()

            for func, (vuln_type, base_score, fix) in self.dangerous_functions.items():
                if __import__('re').search(r'(?<![A-Za-z0-9_])' + func + r'\(', line_lower):
                    danger_boost = self._analyze_context(line_lower, lines, i)
                    confidence = min(base_score + danger_boost, 1.0)
                    vulnerabilities.append({
                        'line': line_num,
                        'code': line.strip()[:120],
                        'vulnerability_type': vuln_type,
                        'confidence_score': round(confidence, 3),
                        'suggested_fix': fix,
                        'function': func,
                        'risk_level': self._get_risk_level(confidence),
                        'detection_method': 'Rule match'
                    })

        vulnerabilities.extend(self._extra_rule_findings(lines))

        if vulnerabilities:
            report = self.model_report(code, filename)
            funcs = report.get("functions", []) if report.get("available") else []
            for v in vulnerabilities:
                fn = next((f for f in funcs if f["start_line"] <= v["line"] <= f["end_line"]), None)
                _dp = fn.get("devign_probability") if fn is not None else None
                v['devign_probability'] = round(_dp, 3) if _dp is not None else None
                v['devign_flagged'] = fn.get("devign_flagged") if fn is not None else None
                if fn is not None and fn.get("probability") is not None:
                    v['model_function'] = fn["name"]
                    v['model_probability'] = round(fn["probability"], 3)
                    v['model_flagged'] = bool(fn["is_vulnerable"])
                    v['evidence'] = 'both' if fn["is_vulnerable"] else 'rules_only'
                    v['detection_method'] = 'Rule match + GraphGPS function score'
                else:
                    v['model_function'] = fn["name"] if fn else None
                    v['model_probability'] = None
                    v['model_flagged'] = None
                    v['evidence'] = 'rules_only'

        # Hybrid score = rule confidence + learned model probability (heuristic weights 0.7 / 0.3).
        # confidence_score / risk_level stay rule-based because later modules read them.
        for v in vulnerabilities:
            _rc = float(v.get('confidence_score', 0) or 0)
            _mp = v.get('model_probability')
            _hs = round(0.7 * _rc + 0.3 * float(_mp), 3) if _mp is not None else round(_rc, 3)
            v['hybrid_score'] = _hs
            v['hybrid_risk_level'] = self._get_risk_level(_hs)

        vulnerabilities.sort(key=lambda x: x['confidence_score'], reverse=True)
        return vulnerabilities

    def _extra_rule_findings(self, lines: list) -> list:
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

    def _analyze_context(self, line_lower: str, all_lines: list, line_idx: int) -> float:
        """Analyze surrounding context for a danger boost (local neighbourhood)."""
        boost = 0.0

        # Check for user input patterns
        if any(word in line_lower for word in ['user', 'input', 'argv', 'argc', 'stdin']):
            boost += 0.10

        # Check for buffer declarations nearby
        start = max(0, line_idx - 3)
        end = min(len(all_lines), line_idx + 4)
        for j in range(start, end):
            nearby_line = all_lines[j].lower() if j < len(all_lines) else ''
            if 'char' in nearby_line and '[' in nearby_line:
                boost += 0.05
            if 'buffer' in nearby_line:
                boost += 0.03

        # Check for missing bounds checking
        if 'sizeof' not in line_lower and 'strncpy' not in line_lower:
            boost += 0.02

        return min(boost, 0.25)  # Cap boost

    def generate_heatmap(self, code: str) -> list:
        """
        Rule-based line importance heatmap for code visualization.
        (Line level comes from rules; the GraphGPS model is function level.)
        """
        lines = code.split('\n')
        heatmap = []

        for i, line in enumerate(lines):
            importance = 0.0
            line_lower = line.lower()

            # High importance: dangerous function calls
            for func, (_, base_score, _) in self.dangerous_functions.items():
                if __import__('re').search(r'(?<![A-Za-z0-9_])' + func + r'\(', line_lower):
                    importance = max(importance, base_score)

            # Medium importance: variable declarations
            if any(kw in line_lower for kw in ['char', 'int', 'buffer', 'size', 'len']):
                if '[' in line:
                    importance = max(importance, 0.4)

            # Medium importance: user input handling
            if any(kw in line_lower for kw in ['user', 'input', 'argv', 'scanf', 'gets']):
                importance = max(importance, 0.6)

            # Low importance: control flow
            if any(kw in line_lower for kw in ['if', 'for', 'while']):
                importance = max(importance, 0.2)

            heatmap.append({
                'line': i + 1,
                'importance': round(importance, 3),
                'code': line.strip()[:80]
            })

        for h in self._extra_rule_findings(lines):
            k = h['line'] - 1
            if 0 <= k < len(heatmap):
                heatmap[k]['importance'] = max(heatmap[k]['importance'], round(h['confidence_score'], 3))
        return heatmap

    def _get_risk_level(self, score: float) -> str:
        """Risk level based on confidence score"""
        if score >= 0.8:
            return 'CRITICAL'
        elif score >= 0.6:
            return 'HIGH'
        elif score >= 0.4:
            return 'MEDIUM'
        else:
            return 'LOW'


# Singleton instance
detector = GraphGPSDetector()