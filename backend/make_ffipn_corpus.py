import json
import random
import shutil
import subprocess
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent / "ffipn_corpus"
COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 100
SEED = 7

HDR = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"

T = {}

T["strcpy"] = r"""@HDR@@DEFS@
void @F@(const char *@S@) {
    char @B@[@N@];
    strcpy(@B@, @S@);
    printf("%s\n", @B@);
}

int main(int argc, char **argv) {
    @CALL@
    if (argc > 1) @F@(argv[1]);
    return 0;
}
"""

T["strcat"] = r"""@HDR@@DEFS@
void @F@(const char *@S@) {
    char @B@[@N@] = "id:";
    strcat(@B@, @S@);
    printf("%s\n", @B@);
}

int main(int argc, char **argv) {
    @CALL@
    if (argc > 1) @F@(argv[1]);
    return 0;
}
"""

T["sprintf"] = r"""@HDR@@DEFS@
void @F@(const char *@S@, int id) {
    char @B@[@N@];
    sprintf(@B@, "user-%d-%s", id, @S@);
    puts(@B@);
}

int main(int argc, char **argv) {
    @CALL@
    if (argc > 1) @F@(argv[1], 7);
    return 0;
}
"""

T["gets"] = r"""@HDR@@DEFS@
void @F@(void) {
    char @B@[@N@];
    gets(@B@);
    printf("got: %s\n", @B@);
}

int main(void) {
    @CALL@
    @F@();
    return 0;
}
"""

T["scanf"] = r"""@HDR@@DEFS@
void @F@(void) {
    char @B@[@N@];
    scanf("%s", @B@);
    printf("hello %s\n", @B@);
}

int main(void) {
    @CALL@
    @F@();
    return 0;
}
"""

T["memcpy"] = r"""@HDR@@DEFS@
void @F@(const char *@S@, int n) {
    char @B@[@N@];
    memcpy(@B@, @S@, n);
    printf("%c\n", @B@[0]);
}

int main(int argc, char **argv) {
    @CALL@
    if (argc > 1) @F@(argv[1], (int)strlen(argv[1]));
    return 0;
}
"""

T["fmt_printf"] = r"""@HDR@@DEFS@
void @F@(const char *@S@) {
    printf(@S@);
    printf("\n");
}

int main(int argc, char **argv) {
    @CALL@
    if (argc > 1) @F@(argv[1]);
    return 0;
}
"""

T["fmt_fprintf"] = r"""@HDR@@DEFS@
void @F@(const char *@S@) {
    fprintf(stderr, @S@);
    fprintf(stderr, "\n");
}

int main(int argc, char **argv) {
    @CALL@
    if (argc > 1) @F@(argv[1]);
    return 0;
}
"""

T["malloc_null"] = r"""@HDR@@DEFS@
int *@F@(int n) {
    int *@P@ = (int *)malloc(@N@ * sizeof(int));
    @P@[0] = n;
    return @P@;
}

int main(void) {
    @CALL@
    int *r = @F@(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
"""

T["int_overflow"] = r"""@HDR@@DEFS@
int *@F@(int n) {
    int *@P@ = (int *)malloc(n * sizeof(int));
    if (@P@ == NULL) return NULL;
    for (int i = 0; i < n; i++) @P@[i] = i;
    return @P@;
}

int main(int argc, char **argv) {
    @CALL@
    int n = argc > 1 ? atoi(argv[1]) : 4;
    int *r = @F@(n);
    if (r) { printf("%d\n", r[0]); free(r); }
    return 0;
}
"""

T["use_after_free"] = r"""@HDR@@DEFS@
void @F@(const char *@S@) {
    char *@P@ = (char *)malloc(@N@);
    if (!@P@) return;
    strncpy(@P@, @S@, @N@ - 1);
    @P@[@N@ - 1] = 0;
    free(@P@);
    printf("%s\n", @P@);
}

int main(int argc, char **argv) {
    @CALL@
    if (argc > 1) @F@(argv[1]);
    return 0;
}
"""

T["double_free"] = r"""@HDR@@DEFS@
void @F@(int flag) {
    char *@P@ = (char *)malloc(@N@);
    if (!@P@) return;
    @P@[0] = 'a';
    @P@[1] = 0;
    free(@P@);
    if (flag) free(@P@);
}

int main(int argc, char **argv) {
    @CALL@
    @F@(argc > 1);
    return 0;
}
"""

DEFS = [
    "",
    "\nstatic int clamp(int v) { return v < 0 ? 0 : v; }\n",
    "\nstatic void banner(void) { puts(\"start\"); }\n",
    "\nstatic int twice(int v) { return v * 2; }\n",
]
CALLS = {
    DEFS[0]: "",
    DEFS[1]: "(void)clamp(3);",
    DEFS[2]: "banner();",
    DEFS[3]: "(void)twice(2);",
}
NAMES = ["parse_name", "copy_user", "read_field", "load_entry", "store_name", "handle_input",
         "process_line", "set_label", "fill_record", "build_msg", "init_session", "update_title",
         "read_token", "save_path", "make_buf", "load_cfg", "apply_cmd"]
SRC = ["input", "src", "user", "text", "arg", "value", "s"]
BUF = ["buf", "name", "dest", "line", "tmp", "out", "field", "msg", "data", "cmd"]
PTR = ["p", "mem", "block", "arr", "ptr"]
SIZES = [8, 16, 24, 32, 64, 128]


def render(tmpl, rnd):
    d = rnd.choice(DEFS)
    f = rnd.choice(NAMES)
    out = (tmpl.replace("@HDR@", HDR).replace("@DEFS@", d).replace("@CALL@", CALLS[d])
           .replace("@F@", f).replace("@S@", rnd.choice(SRC)).replace("@B@", rnd.choice(BUF))
           .replace("@P@", rnd.choice(PTR)).replace("@N@", str(rnd.choice(SIZES))))
    return out, f


def main():
    rnd = random.Random(SEED)
    OUT.mkdir(exist_ok=True)
    kinds = list(T.keys())
    manifest = []
    for i in range(COUNT):
        kind = kinds[i % len(kinds)]
        src, fname = render(T[kind], rnd)
        name = f"ff_{i + 1:03d}_{kind}.c"
        (OUT / name).write_text(src, encoding="utf-8", newline="\n")
        manifest.append({"file": name, "kind": kind, "function": fname})
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(f"wrote {len(manifest)} files to {OUT}")

    cc = shutil.which("gcc") or shutil.which("clang")
    if not cc:
        print("no gcc/clang on PATH - skipped syntax check")
        return
    bad = 0
    for m in manifest:
        r = subprocess.run([cc, "-fsyntax-only", "-w", str(OUT / m["file"])], capture_output=True, text=True)
        if r.returncode != 0:
            bad += 1
            print("SYNTAX FAIL:", m["file"], r.stderr.strip().splitlines()[:1])
    print(f"syntax check with {Path(cc).name}: {len(manifest) - bad} ok, {bad} failed")


main()