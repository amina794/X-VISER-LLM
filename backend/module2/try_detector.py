import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from detector import detector

SAMPLES = {
"strcpy_overflow": '''#include <string.h>
void copy_name(char *input) {
    char buf[16];
    strcpy(buf, input);
}
''',
"safe_strncpy": '''#include <string.h>
void copy_name(char *input) {
    char buf[16];
    strncpy(buf, input, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\\0';
}
''',
"malloc_int_overflow": '''#include <stdlib.h>
int *make(int n) {
    int *p = (int *)malloc(n * sizeof(int));
    for (int i = 0; i < n; i++) p[i] = i;
    return p;
}
''',
"malloc_checked_safe": '''#include <stdlib.h>
int *make(size_t n) {
    if (n == 0 || n > 1000) return NULL;
    int *p = (int *)calloc(n, sizeof(int));
    if (p == NULL) return NULL;
    return p;
}
''',
"format_string": '''#include <stdio.h>
void show(char *user) {
    printf(user);
}
''',
"use_after_free": '''#include <stdlib.h>
#include <stdio.h>
void f(void) {
    char *p = (char *)malloc(10);
    free(p);
    p[0] = 'a';
    printf("%c", p[0]);
}
''',
}

for name, code in SAMPLES.items():
    rep = detector.model_report(code)
    print(f"\n=== {name} ===")
    if not rep.get("available"):
        print("  MODEL UNAVAILABLE:", rep.get("error"))
    else:
        for f in rep["functions"]:
            print(f"  function {f['name']}: prob={f.get('probability')} flagged={f.get('is_vulnerable')} err={f.get('error')}")
    for v in detector.analyze_code(code):
        print(f"  rule L{v['line']} {v['vulnerability_type']:18s} rule_conf={v['confidence_score']} "
              f"model_prob={v.get('model_probability')} evidence={v.get('evidence')}")