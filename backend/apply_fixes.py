import py_compile
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def edit(rel, fn):
    p = ROOT / rel
    s = p.read_text(encoding="utf-8")
    s2 = fn(s)
    shutil.copy(p, str(p) + ".bak_fix1")
    p.write_text(s2, encoding="utf-8")
    py_compile.compile(str(p), doraise=True)
    print("OK", rel)


def klee_fix(s):
    if "klee_assume(" in s:
        raise SystemExit("harness_generator already has klee_assume - not patching twice")
    out, n = [], 0
    for line in s.split("\n"):
        out.append(line)
        if line.strip().startswith("decls.append(f'    klee_make_symbolic({sym_name}, sizeof("):
            indent = line[: len(line) - len(line.lstrip())]
            out.append(indent + "decls.append(f'    klee_assume({sym_name}[sizeof({sym_name}) - 1] == 0);')")
            n += 1
    assert n == 1, f"expected exactly 1 array klee_make_symbolic line, found {n}"
    return "\n".join(out)


def fuzz_fix(s):
    reps = [
        ("if (rand() % 10 == 0) {{ free({var}); {var} = NULL; }} /* occasionally fuzz NULL too */",
         "/* NULL fuzzing off: it measures NULL handling, not the vulnerability fix */"),
        ("(rand() % 3 == 0) ? NULL : malloc(64)", "malloc(64)"),
        ("srand((unsigned int)time(NULL));", "srand(12345u);"),
        ("[str(bin_path)], capture_output=True, text=True, timeout=timeout_seconds)",
         "[str(bin_path)], capture_output=True, text=True, timeout=timeout_seconds, stdin=subprocess.DEVNULL)"),
        ("(random lengths, boundary ints, NULLs)", "(random lengths, boundary ints)"),
    ]
    for a, b in reps:
        assert s.count(a) == 1, "not found exactly once: " + a
        s = s.replace(a, b)
    return s


edit(r"module3\harness_generator.py", klee_fix)
edit(r"module5\fuzz_checker.py", fuzz_fix)
print("ALL FIXES APPLIED (restart the backend to use them)")