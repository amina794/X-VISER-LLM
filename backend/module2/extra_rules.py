"""extra_rules.py - extra line-level rules: Format String, Integer Overflow, Null Pointer Dereference.

find_hits(lines) returns dicts: line (1-based), vulnerability_type, base_score, suggested_fix, function.
detector.py turns them into normal findings (same fields as the dangerous_functions rules).
"""
import re

FMT_FUNCS = {
    "printf": 0, "wprintf": 0, "vprintf": 0,
    "fprintf": 1, "vfprintf": 1, "dprintf": 1, "syslog": 1,
    "snprintf": 2, "vsnprintf": 2,
}
_FMT_CALL = re.compile(r"(?<![\w.>])(" + "|".join(FMT_FUNCS) + r")\s*\(")
_ALLOC_SIZE = re.compile(r"(?<![\w.>])(malloc|realloc|alloca)\s*\(")
_ALLOC_ASSIGN = re.compile(r"(\w+)\s*=\s*(?:\([^()]*\)\s*)?(malloc|calloc|realloc|strdup|fopen)\s*\(")
_GUARDS = ("SIZE_MAX", "INT_MAX", "UINT_MAX", "LONG_MAX", "overflow", "__builtin_mul")
_WRITE_FUNCS = "strcpy|strcat|memcpy|memset|memmove|strncpy|strncat|sprintf|snprintf|fread|fgets|fputs|fprintf|fscanf"


def _is_comment(line):
    return line.strip().startswith(("//", "/*", "*"))


def split_call_args(text, open_idx):
    """Top-level comma separated arguments of the call whose '(' is at open_idx.
    Returns (args, closed). closed=False if the call does not finish on this line."""
    args, cur, depth, quote, i = [], [], 0, None, open_idx + 1
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            if depth == 0:
                args.append("".join(cur).strip())
                return args, True
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    args.append("".join(cur).strip())
    return args, False


def format_hits(lines):
    hits = []
    for i, line in enumerate(lines):
        if _is_comment(line):
            continue
        m = _FMT_CALL.search(line)
        if not m:
            continue
        idx = FMT_FUNCS[m.group(1)]
        args, closed = split_call_args(line, m.end() - 1)
        if len(args) <= idx or not args[idx]:
            continue
        if not closed and len(args) - 1 == idx:
            continue                                   # format argument is cut off at the line end
        arg = args[idx]
        if re.match(r'^(L|u8|u|U)?"', arg):
            continue                                   # string literal = safe
        if re.match(r"^[A-Z][A-Z0-9_]*$", arg) or re.match(r"^_\s*\(", arg):
            continue                                   # constant macro / gettext
        hits.append({"line": i + 1, "vulnerability_type": "Format String", "base_score": 0.80,
                     "suggested_fix": 'Use a constant format string, e.g. printf("%s", value)',
                     "function": m.group(1)})
    return hits


def overflow_hits(lines):
    hits = []
    for i, line in enumerate(lines):
        if _is_comment(line):
            continue
        m = _ALLOC_SIZE.search(line)
        if not m:
            continue
        args, _ = split_call_args(line, m.end() - 1)
        size_arg = args[1] if m.group(1) == "realloc" and len(args) > 1 else (args[0] if args else "")
        if m.group(1) == "realloc" and len(args) < 2:
            continue
        stripped = re.sub(r"sizeof\s*\([^()]*\)", "", size_arg)
        stripped = re.sub(r"sizeof\s+\w+", "", stripped)
        if not re.search(r"\*|<<", stripped):
            continue
        tokens = re.findall(r"[A-Za-z_]\w*", stripped)
        if not any(not t.isupper() for t in tokens):
            continue                                   # only constants / ALL_CAPS macros
        window = "\n".join(lines[max(0, i - 6): i + 1]).lower()
        if any(g.lower() in window for g in _GUARDS):
            continue                                   # an overflow guard is nearby
        hits.append({"line": i + 1, "vulnerability_type": "Integer Overflow", "base_score": 0.65,
                     "suggested_fix": "Check the multiplication for overflow before allocating "
                                      "(n > SIZE_MAX / sizeof(T)), or use calloc()",
                     "function": m.group(1)})
    return hits


def null_hits(lines):
    hits = []
    n = len(lines)
    for i, line in enumerate(lines):
        if _is_comment(line):
            continue
        m = _ALLOC_ASSIGN.search(line)
        if not m:
            continue
        if any(t in line for t in ("if (", "if(", "while", "==", "!=", "?")):
            continue                                   # checked on the same line
        v = re.escape(m.group(1))
        check_re = re.compile(r"(\bif\b|\bwhile\b|assert)[^;{]*\b" + v + r"\b"
                              r"|\b" + v + r"\s*[!=]=\s*(NULL|0|nullptr)\b"
                              r"|\b(NULL|0|nullptr)\s*[!=]=\s*" + v + r"\b"
                              r"|!\s*" + v + r"\b")
        free_re = re.compile(r"\bfree\s*\(\s*" + v + r"\b")
        deref_re = re.compile(r"\*\s*" + v + r"\b"
                              r"|\b" + v + r"\s*(\[|->)"
                              r"|\b(" + _WRITE_FUNCS + r")\s*\(\s*(\([^()]*\)\s*)?" + v + r"\b")
        for j in range(i + 1, min(i + 13, n)):
            L = lines[j]
            if L.startswith("}"):
                break                                  # end of the function
            if free_re.search(L) or check_re.search(L):
                break                                  # freed or checked first
            if deref_re.search(L):
                hits.append({"line": j + 1, "vulnerability_type": "Null Pointer Dereference",
                             "base_score": 0.70,
                             "suggested_fix": "Check the allocation result for NULL before using the pointer",
                             "function": m.group(2)})
                break
    return hits


def find_hits(lines):
    seen, out = set(), []
    for h in format_hits(lines) + overflow_hits(lines) + null_hits(lines):
        key = (h["vulnerability_type"], h["line"])
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out