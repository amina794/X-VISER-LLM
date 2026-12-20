import os
import sys
from pathlib import Path

os.environ["XVISER_USE_MODEL"] = "0"          # rules only, fast
sys.path.insert(0, str(Path(__file__).resolve().parent))
from detector import detector

ALL = {"Format String", "Integer Overflow", "Null Pointer Dereference", "Buffer Overflow",
       "Use-After-Free", "Command Injection", "Memory Management"}

CASES = [
    ("fmt: printf(user)", """void f(char *user) {
    printf(user);
}
""", {"Format String"}, set()),
    ("fmt: printf literal is safe", """void f(char *user) {
    printf("%s", user);
}
""", set(), {"Format String"}),
    ("fmt: fprintf(stderr, msg)", """void f(char *msg) {
    fprintf(stderr, msg);
}
""", {"Format String"}, set()),
    ("fmt: fprintf literal is safe", """void f(char *msg) {
    fprintf(stderr, "%s", msg);
}
""", set(), {"Format String"}),
    ("fmt: snprintf(buf, n, fmt)", """void f(char *fmt) {
    char buf[32];
    snprintf(buf, sizeof(buf), fmt);
}
""", {"Format String"}, set()),
    ("fmt: snprintf literal is safe", """void f(char *s) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%s", s);
}
""", set(), {"Format String"}),
    ("fmt: printf(MACRO) is safe", """void f(void) {
    printf(MSG);
}
""", set(), {"Format String"}),
    ("int: malloc(n * sizeof) unguarded", """void f(int n) {
    int *p = (int *)malloc(n * sizeof(int));
    if (p == NULL) return;
    p[0] = 1;
    free(p);
}
""", {"Integer Overflow"}, {"Null Pointer Dereference"}),
    ("int: guarded multiplication is safe", """void f(size_t n) {
    if (n > SIZE_MAX / sizeof(int)) return;
    int *p = (int *)malloc(n * sizeof(int));
    if (p == NULL) return;
    p[0] = 1;
    free(p);
}
""", set(), {"Integer Overflow", "Null Pointer Dereference"}),
    ("int: constant size is safe", """void f(void) {
    int *p = (int *)malloc(10 * sizeof(int));
    if (p == NULL) return;
    p[0] = 1;
    free(p);
}
""", set(), {"Integer Overflow"}),
    ("null: unchecked malloc then p[0]", """void f(void) {
    char *p = (char *)malloc(16);
    p[0] = 'a';
    free(p);
}
""", {"Null Pointer Dereference"}, set()),
    ("null: checked malloc is safe", """void f(void) {
    char *p = (char *)malloc(16);
    if (p == NULL) { return; }
    p[0] = 'a';
    free(p);
}
""", set(), {"Null Pointer Dereference"}),
    ("null: check inside the assignment is safe", """void f(void) {
    char *p;
    if ((p = (char *)malloc(16)) == NULL) return;
    p[0] = 'a';
    free(p);
}
""", set(), {"Null Pointer Dereference"}),
    ("uaf: still found, no null-pointer noise", """void f(void) {
    char *p = (char *)malloc(10);
    free(p);
    p[0] = 'a';
}
""", {"Use-After-Free"}, {"Null Pointer Dereference"}),
    ("old rule: strcpy still found", """void f(char *s) {
    char b[4];
    strcpy(b, s);
}
""", {"Buffer Overflow"}, set()),
    ("safe code: no findings at all", """void f(char *src) {
    char dst[16];
    strncpy(dst, src, sizeof(dst) - 1);
    dst[sizeof(dst) - 1] = 0;
    printf("%s", dst);
}
""", set(), ALL),
]

passed = 0
for name, code, must_have, must_lack in CASES:
    types = {v["vulnerability_type"] for v in detector.analyze_code(code)}
    ok = must_have <= types and not (types & must_lack)
    passed += ok
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"   -> got {sorted(types)}"))
print(f"\n{passed}/{len(CASES)} passed")